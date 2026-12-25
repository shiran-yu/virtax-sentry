#!/usr/bin/python3
# Process 1 of the QEMU guest in qemu.sh: does by itself what a virtax machine is told with `vx machine exec`.
import ctypes, os, socket, struct, subprocess, sys, threading, time

libc = ctypes.CDLL(None)
for kind, at in (("proc", "/proc"), ("sysfs", "/sys"), ("devtmpfs", "/dev")):
    os.makedirs(at, exist_ok=True)
    libc.mount(kind.encode(), at.encode(), kind.encode(), 0, None)
import fcntl
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
fcntl.ioctl(s, 0x8914, struct.pack("16sH14x", b"lo", 1 | 64))
# An interface with an address where nobody answers.
tun = os.open("/dev/net/tun", os.O_RDWR)
fcntl.ioctl(tun, 0x400454ca, struct.pack("16sH14x", b"tun0", 0x1001))
fcntl.ioctl(s, 0x8916, struct.pack("16sHH4s8x", b"tun0", socket.AF_INET, 0, socket.inet_aton("10.9.0.2")))
fcntl.ioctl(s, 0x891c, struct.pack("16sHH4s8x", b"tun0", socket.AF_INET, 0, socket.inet_aton("255.255.255.0")))
fcntl.ioctl(s, 0x8914, struct.pack("16sH14x", b"tun0", 1 | 64))
console = os.open("/dev/ttyS0", os.O_RDWR)
for fd in (0, 1, 2):
    os.dup2(console, fd)
def wire():  # what really leaves, for check.py
    while True:
        p = os.read(tun, 2000)
        if p[0] >> 4 == 4 and p[9] == 17:
            own, far = struct.unpack("!HH", p[20:24])
            if far == 5300:
                os.write(1, f"wire udp {socket.inet_ntoa(p[12:16])}:{own} {socket.inet_ntoa(p[16:20])}:{far}\n".encode())
threading.Thread(target=wire, daemon=True).start()
run = lambda *a, **k: subprocess.Popen(["/usr/bin/python3", "/guest.py", *map(str, a)], **k)
run("serve", 9000)
time.sleep(1)
run("clients", "127.0.0.1", 9000, "10.9.0")
time.sleep(15)
run("ps").wait()
print("listed", flush=True); time.sleep(int(os.environ.get("QUIET", 60)))
print("ps-again", flush=True)
run("ps").wait()
print("churning", flush=True)
run("churn", int(os.environ.get("CHURN", 40))).wait()
run("crowd", 20, 20000)
while True:
    time.sleep(3600)
