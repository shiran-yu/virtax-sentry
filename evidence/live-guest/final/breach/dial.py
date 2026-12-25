import socket, sys
s = socket.socket(); s.settimeout(15)
try: s.connect(("198.51.100.2", int(sys.argv[1])))
except OSError as e: print(type(e).__name__)
