**Evil Printer – mDNS Spoofer**

A utility for spoofing the IP address in mDNS responses of the _ipp._tcp.local service.

**Features**

Sends mDNS responses with a specified IP address

Emulates an IPP printer

Works on Windows (built via cross-compilation)

Pure Go, no dependencies

**Build** 

# For Windows
GOOS=windows GOARCH=amd64 go build -o evilPrinter.exe

# For Linux
go build -o evilPrinter

**Usage**
.\evilPrinter.exe -ip 127.0.0.1 -name "Evil Virtual Printer" -port 631

**Parameters**

-ip — IP address for the A record (required)

-name — Service name (default: "Virtual IPP Printer")

-host — Hostname (default: <name>.local)

-port — Port (default: 631)

-interval — Announcement interval in seconds (default: 5)

-time — Runtime in seconds (0 = infinite, default: 0)

**License**

MIT
