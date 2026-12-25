use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use anyhow::{Context, Result};
use sentry_proto::virtax::control::cluster::cluster_client::ClusterClient;
use sentry_proto::virtax::control::cluster::{Event, EventsRequest, event};
use sentry_proto::virtax::control::machine::machine_client::MachineClient;
use sentry_proto::virtax::control::machine::{
    EgressRequest, GetRequest as GetMachineRequest, ListRequest, PauseRequest,
};
use sentry_proto::virtax::control::point::ListRequest as ListPointsRequest;
use sentry_proto::virtax::control::point::point_client::PointClient;
use sentry_proto::virtax::machine::{Egress, Phase, Shape, device, egress};
use tokio::sync::{Notify, mpsc};
use tokio::time::{Instant, sleep, sleep_until, timeout};
use tonic::metadata::MetadataValue;
use tonic::transport::{Channel, Endpoint};
use tonic::{Code, Request, Response, Status, Streaming};
use tracing::{info, warn};

use crate::identity::{Captured, ClusterInput, List, Listed, MachineRow};
use crate::maps_io::monotonic_ns;

/// The most a call may take, its connection included.
const CALL: Duration = Duration::from_secs(2);
/// virtax does not say when it left events out, so the list is taken again even if none came.
const LIST_EVERY: Duration = Duration::from_secs(if cfg!(test) { 5 } else { 30 });
/// A list that waits for a pause in the events waits no longer than this.
const LIST_WAITS: Duration = Duration::from_millis(500);
/// A list older than this means that nobody tells sentryd about new machines.
const LIST_OLD: Duration = Duration::from_secs(75);
/// Failing for this long is no hiccup: it is tried every second or few.
const LIST_FAILS: Duration = Duration::from_secs(5);
const PAUSES: (Duration, Duration) = (Duration::from_millis(250), Duration::from_secs(3));
/// Upstream's name for the disk that a machine starts from.
const BOOT: &str = "boot";

/// "Nothing" is `Everything(false)`; an empty rule list lets everything out, as no rule matches.
pub const NOTHING: Egress = Egress {
    egress: Some(egress::Egress::Everything(false)),
};

/// One that says nothing at all lets nothing out either (upstream's `entries::egress`).
pub fn lets_nothing_out(egress: &Egress) -> bool {
    matches!(
        egress.egress,
        None | Some(egress::Egress::Everything(false))
    )
}

fn runs(phase: Phase) -> bool {
    matches!(phase, Phase::Running | Phase::Paused)
}

fn boot_disk(shape: Option<&Shape>) -> Option<String> {
    let mut devices = shape?.devices.iter();
    devices.find_map(|device| match &device.kind {
        Some(device::Kind::Block(block)) if block.name == BOOT => Some(block.disk.clone()),
        _ => None,
    })
}

/// What `Machine/Get` shows of a machine.
#[derive(Clone, Debug, PartialEq)]
pub struct MachineNow {
    pub phase: Phase,
    /// Name and egress of each net.
    pub nets: Vec<(String, Egress)>,
}

impl MachineNow {
    pub fn egress(&self, net: &str) -> Option<&Egress> {
        self.nets.iter().find(|(name, _)| name == net).map(|n| &n.1)
    }
}

async fn in_time<T>(call: impl Future<Output = Result<Response<T>, Status>>) -> Result<T, Status> {
    match timeout(CALL, call).await {
        Ok(answer) => answer.map(Response::into_inner),
        Err(_) => Err(Status::deadline_exceeded("no answer in time")),
    }
}

/// Why there is no control API although one was asked for.
static REFUSED: Mutex<Option<String>> = Mutex::new(None);

pub fn refused() -> Option<String> {
    let refused = REFUSED.lock();
    refused.unwrap_or_else(PoisonError::into_inner).clone()
}

#[derive(Default)]
struct Contact {
    /// When the last list came.
    listed: Option<Instant>,
    /// Since when none comes, and why.
    failing: Option<(Instant, String)>,
    /// Whether the events are being followed.
    follows: bool,
}

/// The channel connects by itself, at the first call and again after a loss.
#[derive(Clone)]
pub struct VirtaxControl {
    channel: Channel,
    bearer: Option<MetadataValue<tonic::metadata::Ascii>>,
    contact: Arc<Mutex<Contact>>,
    list_now: Arc<Notify>,
}

impl VirtaxControl {
    /// Fails only on an address or a key that cannot be one, and then /healthz does too.
    pub async fn connect(endpoint: &str, api_key: Option<&str>) -> Result<Self> {
        let made = Self::new(endpoint, api_key);
        if let Err(e) = &made {
            let mut refused = REFUSED.lock().unwrap_or_else(PoisonError::into_inner);
            *refused = Some(format!("{e:#}"));
        }
        made
    }

    fn new(endpoint: &str, api_key: Option<&str>) -> Result<Self> {
        let uri = if endpoint.starts_with("http://") || endpoint.starts_with("https://") {
            endpoint.to_string()
        } else if endpoint.contains(':') {
            format!("http://{endpoint}")
        } else {
            format!("http://{endpoint}:7400")
        };
        let channel = Endpoint::from_shared(uri.clone())
            .with_context(|| format!("invalid virtax API URI {uri}"))?
            .connect_timeout(CALL)
            .http2_keep_alive_interval(Duration::from_secs(10))
            .keep_alive_timeout(Duration::from_secs(5))
            .keep_alive_while_idle(true)
            .connect_lazy();

        let bearer = match api_key {
            Some(k) if !k.trim().is_empty() => Some(
                format!("Bearer {}", k.trim())
                    .parse()
                    .context("invalid bearer API key")?,
            ),
            _ => None,
        };
        Ok(Self {
            channel,
            bearer,
            contact: Arc::default(),
            list_now: Arc::default(),
        })
    }

    fn auth<T>(&self, msg: T) -> Request<T> {
        let mut req = Request::new(msg);
        if let Some(ref b) = self.bearer {
            req.metadata_mut().insert("authorization", b.clone());
        }
        req
    }

    fn contact(&self) -> std::sync::MutexGuard<'_, Contact> {
        self.contact.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether sentryd hears of new machines and changes: for /healthz.
    pub fn in_touch(&self) -> Result<(), String> {
        let contact = self.contact();
        if let Some((since, why)) = &contact.failing
            && since.elapsed() > LIST_FAILS
        {
            let since = since.elapsed().as_secs();
            return Err(format!(
                "no whole list of machines and Points for {since} s: {why}"
            ));
        }
        match contact.listed {
            None => Err("no machine list since the start".into()),
            Some(at) if at.elapsed() > LIST_OLD => Err(format!(
                "last machine list {} s ago",
                at.elapsed().as_secs()
            )),
            _ if !contact.follows => Err("the event stream is down".into()),
            _ => Ok(()),
        }
    }

    /// Whether a machine list has come since the start.
    pub fn listed(&self) -> bool {
        self.contact().listed.is_some()
    }

    /// For one who finds the table of machines wrong.
    pub fn list_again(&self) {
        self.list_now.notify_one();
    }

    #[cfg(test)]
    pub async fn asked_for_a_list(&self) -> bool {
        let asked = timeout(Duration::from_millis(1), self.list_now.notified());
        asked.await.is_ok()
    }

    async fn points(&self) -> Result<Vec<Captured>, Status> {
        let mut client = PointClient::new(self.channel.clone());
        let answer = in_time(client.list(self.auth(ListPointsRequest::default()))).await?;
        let points = answer.points.into_iter().map(|point| {
            let mut disks = point.disks.into_iter();
            let disk = disks.find(|disk| disk.name == BOOT);
            Captured {
                of: point.of,
                disk: disk.map(|disk| disk.disk),
            }
        });
        Ok(points.collect())
    }

    /// Every machine, every net and every Point. A machine can be captured and removed between two
    /// calls, or a Point be forked and deleted, so the Points are asked for before and after.
    pub async fn list(&self) -> Result<List> {
        let before = self.points().await;
        let mut client = MachineClient::new(self.channel.clone());
        let machines = in_time(client.list(self.auth(ListRequest::default()))).await;
        let points = match (before, self.points().await) {
            (Ok(before), Ok(after)) => Ok([before, after].concat()),
            (Err(e), _) | (_, Err(e)) => Err(e),
        };
        let mut contact = self.contact();
        let failed = machines.as_ref().err().or(points.as_ref().err());
        match failed {
            None => contact.failing = None,
            Some(e) => {
                let why = || (Instant::now(), e.message().to_string());
                contact.failing.get_or_insert_with(why);
            }
        }
        let resp = machines?;
        contact.listed = Some(Instant::now());
        drop(contact);
        let mut list = List {
            at: monotonic_ns(),
            points: points.ok(),
            ..List::default()
        };
        for m in resp.machines {
            let answers = runs(m.phase());
            list.machines.push(Listed {
                machine: m.id.clone(),
                runs: answers,
                from: m.from.clone(),
                disk: boot_disk(m.shape.as_ref()),
            });
            for dev in m.shape.into_iter().flat_map(|shape| shape.devices) {
                if let Some(device::Kind::Net(net)) = dev.kind {
                    list.rows.push(MachineRow {
                        machine: m.id.clone(),
                        net: net.name,
                        network: net.network,
                        address: net.address.and_then(|address| address.parse().ok()),
                        scope: net.scope,
                        names: net.names,
                        answers,
                        labels: m.labels.clone(),
                    });
                }
            }
        }
        Ok(list)
    }

    async fn report(&self, inputs: &mpsc::Sender<ClusterInput>) -> Result<usize> {
        let list = self.list().await?;
        let addresses = list.rows.iter().filter(|row| row.address.is_some());
        let n = addresses.count();
        inputs.send(ClusterInput::List(list)).await?;
        Ok(n)
    }

    /// Reports the list at the start, after every event, after every reconnect, and now and then.
    pub async fn watch_loop(self, inputs: mpsc::Sender<ClusterInput>) {
        let mut pause = PAUSES.0;
        while !inputs.is_closed() {
            let since = Instant::now();
            // First the events, then the list: what happens in between is in one of them.
            let why = match self.subscribe().await {
                Ok(events) => {
                    self.contact().follows = true;
                    if inputs.send(ClusterInput::Again).await.is_err() {
                        return;
                    }
                    self.follow(events, &inputs).await
                }
                Err(e) => e.into(),
            };
            self.contact().follows = false;
            // Without events a list is all there is, and a stream can end before the first one.
            let _ = self.report(&inputs).await;
            warn!(error = %format!("{why:#}"), "Cluster/Events is down; trying again");
            if since.elapsed() > PAUSES.1 {
                pause = PAUSES.0;
            }
            sleep(pause).await;
            pause = (pause * 2).min(PAUSES.1);
        }
    }

    async fn subscribe(&self) -> Result<Streaming<Event>, Status> {
        let mut client = ClusterClient::new(self.channel.clone());
        in_time(client.events(self.auth(EventsRequest {
            after: None,
            follow: Some(true),
            machine: None,
            node: None,
        })))
        .await
    }

    /// Until the stream ends; says why it did.
    async fn follow(
        &self,
        mut events: Streaming<Event>,
        inputs: &mpsc::Sender<ClusterInput>,
    ) -> anyhow::Error {
        let mut list_at = Instant::now();
        let mut synced = false;
        loop {
            tokio::select! {
                // Events that are there already are taken first, so that one list serves them all, but
                // they cannot put it off for ever.
                biased;
                () = sleep_until(list_at + LIST_WAITS) => {}
                event = events.message() => {
                    let input = match event {
                        Ok(Some(event)) => match event.what {
                            Some(event::What::MachineCreated(m)) => {
                                Some(ClusterInput::Created { machine: m.machine })
                            }
                            Some(event::What::MachinePhase(m)) => {
                                let runs = runs(m.to());
                                let machine = m.machine;
                                Some(ClusterInput::Phase { machine, runs })
                            }
                            Some(event::What::MachineRemoved(m)) => {
                                Some(ClusterInput::Removed { machine: m.machine })
                            }
                            _ => None,
                        },
                        Ok(None) => return anyhow::anyhow!("virtax ended the stream"),
                        Err(e) => return e.into(),
                    };
                    if let Some(input) = input && let Err(e) = inputs.send(input).await {
                        return e.into();
                    }
                    list_at = list_at.min(Instant::now());
                    continue;
                }
                () = self.list_now.notified() => {}
                () = sleep_until(list_at) => {}
            }
            list_at = Instant::now()
                + match self.report(inputs).await {
                    Ok(machines) => {
                        if !std::mem::replace(&mut synced, true) {
                            info!(machines, "synced virtax machine IP table");
                        }
                        LIST_EVERY
                    }
                    Err(e) => {
                        warn!(error = %format!("{e:#}"), "failed to sync virtax machines");
                        Duration::from_secs(1)
                    }
                };
        }
    }

    /// `None`: there is no such machine (any more).
    pub async fn get(&self, machine: &str) -> Result<Option<MachineNow>> {
        let mut client = MachineClient::new(self.channel.clone());
        let request = self.auth(GetMachineRequest {
            machine: machine.to_string(),
        });
        let placed = match in_time(client.get(request)).await {
            Ok(placed) => placed,
            Err(e) if e.code() == Code::NotFound => return Ok(None),
            Err(e) => return Err(e).with_context(|| format!("Machine/Get failed for {machine}")),
        };
        let phase = placed.phase();
        let devices = placed.shape.into_iter().flat_map(|shape| shape.devices);
        let nets = devices.filter_map(|device| match device.kind {
            Some(device::Kind::Net(net)) => Some((net.name, net.egress.unwrap_or_default())),
            _ => None,
        });
        Ok(Some(MachineNow {
            phase,
            nets: nets.collect(),
        }))
    }

    pub async fn set_egress(&self, machine: &str, net: &str, egress: Egress) -> Result<()> {
        let mut client = MachineClient::new(self.channel.clone());
        let request = self.auth(EgressRequest {
            machine: machine.to_string(),
            net: net.to_string(),
            egress: Some(egress),
        });
        in_time(client.egress(request))
            .await
            .with_context(|| format!("Machine/Egress failed for {machine}:{net}"))?;
        Ok(())
    }

    pub async fn pause(&self, machine: &str) -> Result<()> {
        let mut client = MachineClient::new(self.channel.clone());
        let request = self.auth(PauseRequest {
            machine: machine.to_string(),
        });
        in_time(client.pause(request))
            .await
            .with_context(|| format!("Machine/Pause failed for {machine}"))?;
        Ok(())
    }
}

/// A stand-in for virtax's control API, for the tests here and in enforce.rs.
#[cfg(test)]
pub mod fake {
    use super::*;
    use sentry_proto::virtax::cluster::{Placed, Wanted};
    use sentry_proto::virtax::control::cluster::cluster_server::{Cluster, ClusterServer};
    use sentry_proto::virtax::control::machine::ListAnswer;
    use sentry_proto::virtax::control::machine::machine_server::{Machine, MachineServer};
    use sentry_proto::virtax::control::point::ListAnswer as ListPointsAnswer;
    use sentry_proto::virtax::control::point::point_server::{Point, PointServer};
    use sentry_proto::virtax::machine::{self, BlockDevice, Device, NetDevice, PointDisk};
    use std::collections::HashSet;
    use tokio_stream::wrappers::{TcpListenerStream, UnboundedReceiverStream};

    pub fn everything() -> Egress {
        Egress {
            egress: Some(egress::Egress::Everything(true)),
        }
    }

    /// A Point of machine `of`, with its boot disk and another.
    pub fn point(of: &str) -> machine::Point {
        let disk = |name: &str| PointDisk {
            name: name.into(),
            disk: format!("dsk_{name}_of_{of}"),
        };
        machine::Point {
            of: of.into(),
            disks: vec![disk("data"), disk(BOOT)],
            ..machine::Point::default()
        }
    }

    /// A running machine with these nets, their egress open.
    pub fn machine(id: &str, nets: &[(&str, Option<&str>)]) -> Placed {
        let net = |(name, address): &(&str, Option<&str>)| Device {
            kind: Some(device::Kind::Net(NetDevice {
                name: (*name).into(),
                network: "net_1".into(),
                address: address.map(Into::into),
                egress: Some(everything()),
                names: vec!["db".into()],
                ..NetDevice::default()
            })),
        };
        let disk = |name: &str| Device {
            kind: Some(device::Kind::Block(BlockDevice {
                name: name.into(),
                disk: format!("dsk_{name}"),
                ..BlockDevice::default()
            })),
        };
        let disks = [disk("data"), disk(BOOT)];
        let mut placed = Placed {
            id: id.into(),
            shape: Some(Shape {
                devices: disks.into_iter().chain(nets.iter().map(net)).collect(),
                ..Shape::default()
            }),
            labels: [("sentry.policy".into(), "web".into())].into(),
            from: Some("pnt_1".into()),
            ..Placed::default()
        };
        placed.set_phase(Phase::Running);
        placed
    }

    /// What becomes of a caller who asks for events.
    #[derive(Clone, Copy, Default)]
    pub enum Stream {
        #[default]
        Stays,
        Refused,
        EndsAtOnce,
        NeverPauses,
    }

    #[derive(Default)]
    pub struct World {
        pub stream: Stream,
        /// Without it nobody gets an answer.
        pub key: Option<String>,
        pub machines: Vec<Placed>,
        /// What each `Point/List` answers, one after the other; the last one stays.
        pub points: Vec<Result<Vec<machine::Point>, Status>>,
        /// Made just before a caller is subscribed: no event tells of it.
        pub made_before_events: Vec<Placed>,
        pub followers: Vec<mpsc::UnboundedSender<Result<Event, Status>>>,
        /// Calls about these machines are never answered.
        pub stuck: HashSet<String>,
        /// Says yes to that many changes and forgets them.
        pub forgets: u32,
        /// Does that many changes, but the next Get after each fails.
        pub unseen: u32,
        pub blind: bool,
        /// Every change asked for: "egress a eth0", "pause a".
        pub asked: Vec<String>,
    }

    #[derive(Clone, Default)]
    pub struct Fake(pub Arc<Mutex<World>>);

    impl Fake {
        pub fn world(&self) -> std::sync::MutexGuard<'_, World> {
            self.0.lock().unwrap()
        }

        pub fn tell(&self, what: event::What) {
            let event = Event {
                what: Some(what),
                ..Event::default()
            };
            for follower in &self.world().followers {
                let _ = follower.send(Ok(event.clone()));
            }
        }

        async fn change(
            &self,
            id: &str,
            asked: String,
            change: impl FnOnce(&mut Placed),
        ) -> Result<Placed, Status> {
            let stuck = self.world().stuck.contains(id);
            if stuck {
                std::future::pending::<()>().await;
            }
            let mut world = self.world();
            world.asked.push(asked);
            let forget = world.forgets > 0;
            world.forgets = world.forgets.saturating_sub(1);
            let found = world.machines.iter_mut().find(|m| m.id == id);
            let found = found.ok_or_else(|| Status::not_found("no such machine"))?;
            if !forget {
                change(found);
            }
            let found = found.clone();
            if world.unseen > 0 {
                world.unseen -= 1;
                world.blind = true;
            }
            Ok(found)
        }

        /// Serves on `address`; dropping what it gives back breaks every connection.
        pub async fn serve(&self, address: &str) -> (String, tokio::task::JoinSet<()>) {
            let listener = tokio::net::TcpListener::bind(address).await.unwrap();
            let address = listener.local_addr().unwrap().to_string();
            let its = self.clone();
            let known = move |request: Request<()>| {
                let key = its.world().key.as_ref().map(|key| format!("Bearer {key}"));
                let said = request.metadata().get("authorization");
                match key
                    .is_none_or(|key| said.is_some_and(|said| said.as_bytes() == key.as_bytes()))
                {
                    true => Ok(request),
                    false => Err(Status::unauthenticated("who are you")),
                }
            };
            let server = tonic::transport::Server::builder()
                .add_service(MachineServer::with_interceptor(self.clone(), known.clone()))
                .add_service(ClusterServer::with_interceptor(self.clone(), known.clone()))
                .add_service(PointServer::with_interceptor(self.clone(), known));
            let mut serving = tokio::task::JoinSet::new();
            serving.spawn(async move {
                let _ = server
                    .serve_with_incoming(TcpListenerStream::new(listener))
                    .await;
            });
            (address, serving)
        }
    }

    #[tonic::async_trait]
    impl Machine for Fake {
        async fn list(&self, _: Request<ListRequest>) -> Result<Response<ListAnswer>, Status> {
            let machines = self.world().machines.clone();
            Ok(Response::new(ListAnswer { machines }))
        }

        async fn get(
            &self,
            request: Request<GetMachineRequest>,
        ) -> Result<Response<Placed>, Status> {
            let id = request.into_inner().machine;
            let stuck = self.world().stuck.contains(&id);
            if stuck {
                std::future::pending::<()>().await;
            }
            if std::mem::take(&mut self.world().blind) {
                return Err(Status::unavailable("not now"));
            }
            let found = self.world().machines.iter().find(|m| m.id == id).cloned();
            found
                .map(Response::new)
                .ok_or_else(|| Status::not_found("no such machine"))
        }

        async fn egress(
            &self,
            request: Request<EgressRequest>,
        ) -> Result<Response<Placed>, Status> {
            let EgressRequest {
                machine,
                net,
                egress,
            } = request.into_inner();
            let asked = format!("egress {machine} {net}");
            self.change(&machine, asked, |placed| {
                for device in &mut placed.shape.as_mut().unwrap().devices {
                    if let Some(device::Kind::Net(its)) = &mut device.kind
                        && its.name == net
                    {
                        its.egress = egress.clone();
                    }
                }
            })
            .await
            .map(Response::new)
        }

        async fn pause(&self, request: Request<PauseRequest>) -> Result<Response<Wanted>, Status> {
            let id = request.into_inner().machine;
            self.change(&id, format!("pause {id}"), |placed| {
                placed.set_phase(Phase::Paused);
            })
            .await?;
            Ok(Response::new(Wanted::default()))
        }
    }

    #[tonic::async_trait]
    impl Cluster for Fake {
        async fn events(
            &self,
            _: Request<EventsRequest>,
        ) -> Result<Response<tonic::codegen::BoxStream<Event>>, Status> {
            let (tx, rx) = mpsc::unbounded_channel();
            let mut world = self.world();
            let made = std::mem::take(&mut world.made_before_events);
            world.machines.extend(made);
            match world.stream {
                Stream::Stays => world.followers.push(tx),
                Stream::Refused => return Err(Status::unimplemented("no events here")),
                Stream::EndsAtOnce => {}
                Stream::NeverPauses => {
                    let always = std::iter::repeat_with(|| Ok(Event::default()));
                    return Ok(Response::new(Box::pin(tokio_stream::iter(always))));
                }
            }
            Ok(Response::new(Box::pin(UnboundedReceiverStream::new(rx))))
        }
    }

    #[tonic::async_trait]
    impl Point for Fake {
        async fn list(
            &self,
            _: Request<ListPointsRequest>,
        ) -> Result<Response<ListPointsAnswer>, Status> {
            let mut world = self.world();
            let points = &mut world.points;
            let points = match points.len() {
                0 => Ok(vec![]),
                1 => points[0].clone(),
                _ => points.remove(0),
            };
            points.map(|points| Response::new(ListPointsAnswer { points }))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::fake::{Fake, Stream, everything, machine, point};
    use super::*;
    use sentry_proto::virtax::control::cluster::{MachineCreated, MachinePhase, MachineRemoved};

    async fn any(inputs: &mut mpsc::Receiver<ClusterInput>) -> ClusterInput {
        let input = timeout(Duration::from_secs(10), inputs.recv()).await;
        input.expect("nothing came").unwrap()
    }

    /// The next one that is not about the events themselves.
    async fn next(inputs: &mut mpsc::Receiver<ClusterInput>) -> ClusterInput {
        loop {
            match any(inputs).await {
                ClusterInput::Again => {}
                input => return input,
            }
        }
    }

    fn listed(input: &ClusterInput) -> Vec<&str> {
        match input {
            ClusterInput::List(list) => list.rows.iter().map(|row| row.machine.as_str()).collect(),
            other => panic!("no list: {other:?}"),
        }
    }

    #[tokio::test]
    async fn a_list_comes_first_and_again_after_every_event() {
        let fake = Fake::default();
        fake.world().machines = vec![machine(
            "mch_1",
            &[("eth0", Some("10.64.0.2")), ("eth1", None)],
        )];
        fake.world().points = vec![Ok(vec![point("mch_0")])];
        let (address, _serving) = fake.serve("127.0.0.1:0").await;
        let api = VirtaxControl::connect(&address, None).await.unwrap();
        let row = |net: &str, address| MachineRow {
            machine: "mch_1".into(),
            net: net.into(),
            network: "net_1".into(),
            address,
            scope: None,
            names: vec!["db".into()],
            answers: true,
            labels: [("sentry.policy".into(), "web".into())].into(),
        };
        let captured = Captured {
            of: "mch_0".into(),
            disk: Some("dsk_boot_of_mch_0".into()),
        };
        let list = List {
            at: 0,
            // Asked for twice.
            points: Some(vec![captured.clone(), captured]),
            machines: vec![Listed {
                machine: "mch_1".into(),
                runs: true,
                from: Some("pnt_1".into()),
                disk: Some("dsk_boot".into()),
            }],
            rows: vec![row("eth0", Some([10, 64, 0, 2].into())), row("eth1", None)],
        };
        let is_list = |input| match input {
            ClusterInput::List(it) => {
                assert!(it.at != 0);
                assert_eq!(List { at: 0, ..it }, list);
            }
            other => panic!("no list: {other:?}"),
        };
        let (tx, mut inputs) = mpsc::channel(64);
        assert!(api.in_touch().is_err());
        tokio::spawn(api.clone().watch_loop(tx));
        assert_eq!(any(&mut inputs).await, ClusterInput::Again);
        is_list(any(&mut inputs).await);
        assert_eq!(api.in_touch(), Ok(()));

        let machine = || "mch_2".to_string();
        fake.tell(event::What::MachineCreated(MachineCreated {
            machine: machine(),
        }));
        assert_eq!(
            next(&mut inputs).await,
            ClusterInput::Created { machine: machine() }
        );
        is_list(next(&mut inputs).await);
        for (to, runs) in [
            (Phase::Running, true),
            (Phase::Hibernated, false),
            (Phase::Paused, true),
            (Phase::Stopped, false),
        ] {
            let mut phase = MachinePhase {
                machine: machine(),
                ..MachinePhase::default()
            };
            phase.set_to(to);
            fake.tell(event::What::MachinePhase(phase));
            let machine = machine();
            assert_eq!(
                next(&mut inputs).await,
                ClusterInput::Phase { machine, runs }
            );
            is_list(next(&mut inputs).await);
        }
        fake.tell(event::What::MachineRemoved(MachineRemoved {
            machine: machine(),
        }));
        assert_eq!(
            next(&mut inputs).await,
            ClusterInput::Removed { machine: machine() }
        );
        is_list(next(&mut inputs).await);
        api.list_again();
        is_list(next(&mut inputs).await);
    }

    /// A fork of a Point that is deleted right after is not lost.
    #[tokio::test]
    async fn points_are_listed_before_and_after_the_machines_or_not_at_all() {
        let fake = Fake::default();
        fake.world().machines = vec![machine("a", &[])];
        let (address, _serving) = fake.serve("127.0.0.1:0").await;
        let api = VirtaxControl::connect(&address, None).await.unwrap();
        let no = || Err(Status::unavailable("no points now"));
        for (points, want) in [
            (vec![Ok(vec![point("b")]), Ok(vec![])], Some(vec!["b"])),
            (vec![Ok(vec![]), Ok(vec![point("c")])], Some(vec!["c"])),
            (vec![no(), Ok(vec![point("b")])], None),
            (vec![Ok(vec![point("b")]), no()], None),
        ] {
            fake.world().points = points;
            let list = api.list().await.unwrap();
            // A machine without a net can be the parent of one with a net.
            assert_eq!(list.machines.len(), 1);
            assert!(list.rows.is_empty());
            let of = list.points.as_ref();
            let of = of.map(|all| {
                all.iter()
                    .map(|point| point.of.as_str())
                    .collect::<Vec<_>>()
            });
            assert_eq!(of, want);
            assert_eq!(api.contact().failing.is_some(), want.is_none());
        }
        // For long enough, and /healthz says it.
        api.contact().follows = true;
        api.contact().failing.as_mut().unwrap().0 -= LIST_FAILS * 2;
        assert!(api.in_touch().unwrap_err().contains("no points now"));
    }

    #[tokio::test]
    async fn a_machine_made_while_sentryd_subscribes_is_not_missed() {
        let fake = Fake::default();
        fake.world().machines = vec![machine("a", &[("eth0", None)])];
        fake.world().made_before_events = vec![machine("b", &[("eth0", None)])];
        let (address, _serving) = fake.serve("127.0.0.1:0").await;
        let api = VirtaxControl::connect(&address, None).await.unwrap();
        let (tx, mut inputs) = mpsc::channel(64);
        tokio::spawn(api.watch_loop(tx));
        assert_eq!(listed(&next(&mut inputs).await), ["a", "b"]);
    }

    /// F5
    #[tokio::test]
    async fn the_machines_are_known_whatever_the_event_stream_does() {
        for stream in [Stream::Refused, Stream::EndsAtOnce, Stream::NeverPauses] {
            let fake = Fake::default();
            fake.world().machines = vec![machine("a", &[("eth0", None)])];
            fake.world().stream = stream;
            let (address, _serving) = fake.serve("127.0.0.1:0").await;
            let api = VirtaxControl::connect(&address, None).await.unwrap();
            let (tx, mut inputs) = mpsc::channel(64);
            let watching = tokio::spawn(api.clone().watch_loop(tx));
            assert_eq!(listed(&next(&mut inputs).await), ["a"]);
            // Not only the first time.
            fake.world().machines = vec![machine("b", &[("eth0", None)])];
            while listed(&next(&mut inputs).await) != ["b"] {}
            watching.abort();
        }
    }

    /// Virtax leaves events out and does not say so.
    #[tokio::test]
    async fn a_machine_that_no_event_tells_of_is_found_all_the_same() {
        let fake = Fake::default();
        let (address, _serving) = fake.serve("127.0.0.1:0").await;
        let api = VirtaxControl::connect(&address, None).await.unwrap();
        let (tx, mut inputs) = mpsc::channel(64);
        tokio::spawn(api.watch_loop(tx));
        assert!(listed(&next(&mut inputs).await).is_empty());
        fake.world().machines = vec![machine("a", &[("eth0", None)])];
        assert_eq!(listed(&next(&mut inputs).await), ["a"]);
    }

    #[tokio::test]
    async fn every_call_shows_the_key() {
        let fake = Fake::default();
        fake.world().machines = vec![machine("a", &[("eth0", None)])];
        fake.world().key = Some("k1".into());
        let (address, _serving) = fake.serve("127.0.0.1:0").await;
        for (key, good) in [(Some("k1\n"), true), (Some("k2"), false), (None, false)] {
            let api = VirtaxControl::connect(&address, key).await.unwrap();
            assert_eq!(api.list().await.is_ok(), good);
            assert_eq!(api.subscribe().await.is_ok(), good);
            assert_eq!(api.get("a").await.is_ok(), good);
            assert_eq!(api.set_egress("a", "eth0", NOTHING).await.is_ok(), good);
            assert_eq!(api.pause("a").await.is_ok(), good);
            assert_eq!(api.points().await.is_ok(), good);
        }
    }

    /// F8
    #[tokio::test]
    async fn a_list_that_is_old_or_fails_and_an_address_that_is_none_are_said() {
        let fake = Fake::default();
        let (address, _serving) = fake.serve("127.0.0.1:0").await;
        let api = VirtaxControl::connect(&address, None).await.unwrap();
        api.list().await.unwrap();
        api.contact().follows = true;
        assert_eq!(api.in_touch(), Ok(()));
        // The stream stays, but the list is refused.
        fake.world().key = Some("k1".into());
        assert!(api.list().await.is_err());
        assert_eq!(api.in_touch(), Ok(()));
        api.contact().failing.as_mut().unwrap().0 -= LIST_FAILS * 2;
        assert!(api.list().await.is_err());
        assert!(api.in_touch().unwrap_err().contains("who are you"));
        fake.world().key = None;
        api.list().await.unwrap();
        assert_eq!(api.in_touch(), Ok(()));
        api.contact().listed = Some(Instant::now() - LIST_OLD * 2);
        assert!(api.in_touch().unwrap_err().contains("150 s ago"));

        assert!(VirtaxControl::connect("not a host", None).await.is_err());
        assert!(refused().unwrap().contains("not a host"));
        assert!(
            VirtaxControl::connect(&address, Some("a\nb"))
                .await
                .is_err()
        );
        assert!(refused().unwrap().contains("API key"));
    }

    #[tokio::test]
    async fn virtax_may_start_later_and_go_away_in_between() {
        let free = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = free.local_addr().unwrap().to_string();
        drop(free);
        let api = VirtaxControl::connect(&address, None).await.unwrap();
        let (tx, mut inputs) = mpsc::channel(64);
        tokio::spawn(api.clone().watch_loop(tx));
        sleep(Duration::from_millis(100)).await;

        let fake = Fake::default();
        fake.world().machines = vec![machine("a", &[("eth0", None)])];
        let (_, serving) = fake.serve(&address).await;
        assert_eq!(listed(&next(&mut inputs).await), ["a"]);

        drop(serving);
        fake.world().followers.clear();
        fake.world().machines = vec![machine("b", &[("eth0", None)])];
        sleep(Duration::from_millis(100)).await;
        assert!(api.in_touch().is_err());
        let (_, _serving) = fake.serve(&address).await;
        // The connection from before may still have answered once.
        while listed(&next(&mut inputs).await) != ["b"] {}
    }

    #[tokio::test]
    async fn get_shows_every_net_and_a_removed_machine_is_none_but_a_silent_one_an_error() {
        let fake = Fake::default();
        fake.world().machines = vec![
            machine("a", &[("lan", None), ("wan", None)]),
            machine("s", &[]),
        ];
        fake.world().stuck = ["s".to_string()].into();
        let (address, _serving) = fake.serve("127.0.0.1:0").await;
        let api = VirtaxControl::connect(&address, None).await.unwrap();
        api.set_egress("a", "wan", NOTHING).await.unwrap();
        let now = api.get("a").await.unwrap().unwrap();
        assert_eq!(now.phase, Phase::Running);
        assert_eq!(now.egress("lan"), Some(&everything()));
        assert_eq!(now.egress("wan"), Some(&NOTHING));
        assert_eq!(now.egress("eth0"), None);
        assert_eq!(api.get("gone").await.unwrap(), None);
        let began = Instant::now();
        assert!(api.get("s").await.is_err());
        assert!(began.elapsed() < CALL * 2);
    }

    #[test]
    fn nothing_is_everything_false_and_not_an_empty_rule_list() {
        assert!(matches!(
            NOTHING.egress,
            Some(egress::Egress::Everything(false))
        ));
        assert!(lets_nothing_out(&NOTHING) && lets_nothing_out(&Egress::default()));
        assert!(!lets_nothing_out(&everything()));
        assert!(!lets_nothing_out(&Egress {
            egress: Some(egress::Egress::Rules(Default::default())),
        }));
    }
}
