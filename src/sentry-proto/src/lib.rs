#![allow(clippy::all)]

pub mod virtax {
    pub mod machine {
        tonic::include_proto!("virtax.machine");
    }
    pub mod cluster {
        tonic::include_proto!("virtax.cluster");
    }
    pub mod control {
        pub mod cluster {
            tonic::include_proto!("virtax.control.cluster");
        }
        pub mod machine {
            tonic::include_proto!("virtax.control.machine");
        }
        pub mod point {
            tonic::include_proto!("virtax.control.point");
        }
        pub mod inside {
            tonic::include_proto!("virtax.control.inside");
        }
    }
}
