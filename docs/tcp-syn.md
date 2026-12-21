# Send the TCP SYN of another OS

A server can read the operating system of a client from the first packet of a connection, the TCP SYN. FoxIO JA4T, p0f, and Zardaxt classify clients this way. By default, the SYN comes from the OS that runs tamamo, so an iOS profile on a Windows host arrives in a Windows SYN. For more information, see [The TCP/IP fingerprint comes from your OS](limitations.md#the-tcpip-fingerprint-comes-from-your-os).

On Windows, the `tcp_syn` session option makes every direct connection of a session start with the SYN of another OS. It uses the WinDivert packet filter driver and needs a process that runs as administrator. On other operating systems, and through a proxy, tamamo refuses the option.

## Before you begin

* Use Windows 10 version 1607 or later.
* Get WinDivert 2.2 from its [release page](https://github.com/basil00/WinDivert/releases). tamamo doesn't include WinDivert. WinDivert is a separate project, licensed under the LGPL 3.0 or the GPL 2.0. Use the `x64` directory for 64-bit Python and Node.js, and keep `WinDivert64.sys` next to `WinDivert.dll`.
* Put the WinDivert files in a directory that only administrators can change, such as `C:\Program Files\WinDivert`. A program that runs as administrator loads them, so tamamo refuses them when another account can change `WinDivert.dll`, `WinDivert64.sys`, their directory, or a directory above it. A directory that you create elsewhere, such as under `C:\` or on a second drive, usually lets every signed-in user change it.
* Set the `TAMAMO_WINDIVERT` environment variable to the absolute path of `WinDivert.dll` or of its directory, on a local drive, such as `C:`. tamamo refuses a relative path, because Windows would look for it in directories that other programs can write to. It refuses a network share and a drive that Windows doesn't report as fixed, such as a mapped network drive or a USB stick, before it opens anything there. After it opens the two files, it checks the same for the drive that they are on after links and junctions. Some USB disks report themselves as fixed drives, so this check doesn't replace the next one: keep the files in a directory that only administrators can change.
* Run the program as administrator. WinDivert installs its driver the first time a program opens it. The driver stays loaded until the next restart. To remove it earlier, end every program that uses it, and then run `sc stop WinDivert` and `sc delete WinDivert` as administrator.
* Keep the Windows TCP defaults: SACK turned on and receive window auto-tuning at `normal`. To check them, run `netsh int tcp show global`.

## Send the SYN of the profile's OS

Pass `tcp_syn="profile"` to send the SYN of the OS that the profile claims:

```python
import tamamo

with tamamo.Session(client_identifier="safari_ios_26_0", tcp_syn="profile") as s:
    r = s.get("https://example.com/")
print(s.tcp_syn)   # ios
```

The OS that a profile claims is its `client_os`. To send the SYN of a specific OS, name it: `"windows"`, `"macos"`, `"ios"`, `"linux"`, or `"android"`. A session with `ja3_string` has no profile, so name the OS:

```python
s = tamamo.Session(ja3_string="771,4865-4866-4867,0-10-11-13-16-43-45-51,29-23-24,0", tcp_syn="linux")
```

The default, `None`, leaves the SYN of this host.

The same option exists in the other packages and on the command line:

* Go: `tamamo.WithTCPSyn("profile")`.
* Node.js: `new Session({ profile: 'safari_ios_26_0', tcpSyn: 'profile' })`.
* Command line: `tamamo --tcp-syn profile -p safari_ios_26_0 https://example.com/`.

## What the target sees

| Value | JA4T | TTL | IP ID | TCP timestamps |
| --- | --- | --- | --- | --- |
| `windows` | `64240_2-1-3-1-1-4_1460_8` | 128 | Not zero | No |
| `macos` | `65535_2-1-3-1-1-8-4-0-0_1460_6` | 64 | Zero | Yes |
| `ios` | `65535_2-1-3-1-1-8-4-0-0_1460_6` | 64 | Zero | Yes |
| `linux` | `64240_2-4-8-1-3_1460_7` | 64 | Not zero | Yes |
| `android` | `65535_2-4-8-1-3_1460_8` | 64 | Not zero | Yes |

The JA4T values assume Ethernet, where the MSS is 1460. The MSS stays the one of your network path. The `windows` SYN keeps the window of this host, which is 64240 on stock Windows.

Android 13 sends a window scale of 9, and Android sets the scale per network, from 7 to 12. tamamo sends 8, because it can only lower the window scale of the Windows kernel, which is 8. For the reason, see [How it works](#how-it-works).

The ECN setup of the kernel's SYN stays for `macos` and `ios` and is removed for the other values.

## How it works

The Windows kernel opens and runs the connection, as it does without the option. tamamo changes the connection in two places:

* Before the SYN, tamamo sets two options on the socket: the TTL (`IP_TTL`, or `IPV6_UNICAST_HOPS` for IPv6) and TCP timestamps (`TCP_TIMESTAMPS`). These apply to every packet of the connection, not only to the SYN.
* WinDivert takes the SYN of that socket before it leaves the host. tamamo rewrites the order of the TCP options, the window of the SYN, the window scale, the IP ID, and the ECN flags, and then sends the SYN on. SYNs of other connections pass unchanged.

What the connection depends on stays the kernel's own: the MSS, the sequence numbers, and the windows after the SYN. tamamo only lowers the window scale. The server then reads every window that the kernel sends as smaller than it is, which is safe. With the `macos` and `ios` values, the server sees a quarter of the receive window, and with `linux`, half of it. On a fast link with a long round trip, this can lower the download speed. A higher window scale would make the server send more than the kernel can take, so tamamo never raises it.

When the kernel's SYN can't become the SYN of the target OS, tamamo drops it, and the request fails with an error that starts with `tcp_syn:`. tamamo also drops a SYN that WinDivert takes after its connection attempt has ended, such as the attempt that loses a race between IPv6 and IPv4. To take such a SYN, tamamo keeps WinDivert on the address until the socket of that attempt connects or closes, for one second at most after the last attempt to the address ends. An attempt whose SYN WinDivert took stays for at least half a second after its dial ends and its socket connects or closes, so that a retransmission of its SYN that WinDivert already holds is dropped too. When the socket of an attempt closes before tamamo reads its local port, for example because the attempt is cancelled at once, tamamo can't tell its SYN from the SYN of another program. For about one second after tamamo sees that the socket closed, tamamo drops every SYN to that address and port that no running attempt sent. When WinDivert starts to leave the address before that second ends, this lasts until it has left. tamamo judges each SYN by the time when WinDivert took it, not by the time when tamamo reads it. A SYN that no running attempt sent goes on only when less than a quarter of a second has passed since WinDivert took it, both when tamamo reads it and just before tamamo sends it on. A SYN that waited longer, for example while the program was paused or slowed down on a busy host, may belong to an attempt that tamamo no longer tracks, so tamamo drops it. If that SYN belongs to such an attempt, its socket has connected or closed and sends no other SYN. If it belongs to another program, Windows sends it again. WinDivert also drops a SYN that waits in its queue for a quarter of a second or more. The first time a program sends the SYN of an OS, tamamo checks the driver and the host settings with one connection to `127.0.0.1`, before the request connects. This check also compares the time when WinDivert took its SYN with the clock that tamamo reads, `QueryPerformanceCounter`. When that time is more than a millisecond ahead of the clock, or older than the five seconds that the check may take, the driver uses another clock, and tamamo can't tell how long a SYN waited, so the check fails. Later, tamamo also treats a SYN whose time is more than a millisecond ahead of the clock as one that waited too long.

## What doesn't change

* **The packets after the SYN.** The rest of the connection is the TCP of Windows: the options of later packets, retransmission timing, and congestion control. JA4T and the SYN signatures of p0f and Zardaxt read only the SYN. A classifier that studies the later packets of a connection can still tell Windows.
* **HTTP/3.** QUIC runs over UDP and sends no TCP SYN, and its packets keep the TTL of this host. To keep every request on TCP, pass `disable_http3=True` or `http_version="2"`.
* **DNS.** Queries to a DNS server (`dns="8.8.8.8"`, or the system's resolver) keep the SYN of this host when they go over TCP. A DNS over HTTPS server (`dns="https://..."`) gets the rewritten SYN, like the other connections of the session.
* **IPv6 flow labels.** IPv6 has no IP ID, and tamamo leaves the flow label as the kernel sets it.

## Proxies

Through a proxy, the target sees the SYN of the proxy, not the SYN of this host. A session with `tcp_syn` refuses a proxy:

* `proxy=` raises `SessionConfigurationError` when you create the session.
* A proxy from the environment, such as `HTTPS_PROXY`, raises `SessionConfigurationError` for each request that it would carry, including a redirect. The error names the variable. Exclude the hosts with `NO_PROXY` or `no_proxy=`, or pass `trust_env=False`.

`udp_proxy=` carries only HTTP/3, which sends no TCP SYN, so a session with `tcp_syn` accepts it. Its TCP connections stay direct.

## Errors

The driver and the host settings raise `InvalidRequestError`. tamamo doesn't retry it, because the next attempt would meet the same error.

| Error | Fix |
| --- | --- |
| `set TAMAMO_WINDIVERT to the WinDivert.dll of WinDivert 2.2` | Set `TAMAMO_WINDIVERT`. See [Before you begin](#before-you-begin). |
| `TAMAMO_WINDIVERT must be an absolute path` | Use the full path, such as `C:\Program Files\WinDivert`. |
| `TAMAMO_WINDIVERT must be on a local drive` | Copy WinDivert from the network share, network drive, or removable drive to a local drive, such as `C:\Program Files\WinDivert`. When the error says `past links`, a link or junction in the path leads to such a drive: copy the files themselves. |
| `WinDivert.dll can be changed by ACCOUNT`, or the same for `WinDivert64.sys` or a directory | Move the WinDivert files to `C:\Program Files\WinDivert`, or remove the access of that account. |
| `WinDivert64.sys is a link to another directory` | Copy `WinDivert64.sys` itself next to `WinDivert.dll`. |
| `access denied; the driver needs a process that runs as administrator` | Run the program as administrator. |
| `only in a 64-bit program` | Use 64-bit Python or Node.js, or build the Go program for `amd64`. |
| `the WinDivert driver's timestamp of its SYN` | The WinDivert driver that runs isn't the driver of WinDivert 2.2, so its times don't come from `QueryPerformanceCounter`. End every program that uses WinDivert, run `sc stop WinDivert` as administrator, and use the files of WinDivert 2.2. When the error says `is N old`, the program may also have been paused during the check, for example in a debugger, in a paused virtual machine, or while the computer slept. In that case, try again. |
| `the kernel's SYN has no window scale` or `the kernel's window scale N is below the M of OS` | Run `netsh int tcp set global autotuninglevel=normal` as administrator. |
| `the kernel's SYN does not permit SACK` | Run `netsh int tcp set global sack=enabled` as administrator. |
| `TCP_TIMESTAMPS (Windows 10 1607 or later)` | Update Windows. |
| `the SYN of the connection to ADDRESS did not pass through the filter driver` | Another driver, such as a VPN or a firewall, sent the SYN on its own path, so the target may have received the SYN of this host. Turn the driver off, or don't use `tcp_syn` with it. |

## Check what the target sees

[`tcp_fingerprint()`](diagnostics.md#check-the-tcpip-fingerprint) takes the same option. Without `echo_url`, it reports the SYN that `tcp_syn` sends:

```python
report = tamamo.tcp_fingerprint("safari_ios_26_0", tcp_syn="profile")
print(report["tcp_syn"], report["verdict"])   # ios match
```

To see the SYN as a server sees it, run `scripts/syn_echo.py` on a Linux server and pass its URL as `echo_url`, with the session:

```python
with tamamo.Session(client_identifier="safari_ios_26_0", tcp_syn="profile") as s:
    report = tamamo.tcp_fingerprint(s, echo_url="http://203.0.113.5:8080/")
```

## Security

* A program that runs as administrator can change the whole system. Run as administrator only the program that sends the requests, and only code that you trust.
* tamamo loads WinDivert only when a session with `tcp_syn` sends its first request. Sessions without the option never load it.
* tamamo keeps `WinDivert.dll` and `WinDivert64.sys` open while the program runs, and nobody can write, rename, or delete them meanwhile.
* When the WinDivert driver already runs, or another program has installed the WinDivert service, `WinDivert.dll` uses that driver, not the `WinDivert64.sys` next to it. Only an administrator can load a driver, and Windows loads only a signed one.
* While a connection of the session opens, WinDivert takes the SYNs to the same address and port, including the SYNs of other programs. tamamo sends those on unchanged, with two exceptions, both only while WinDivert stays on that address: while another connection of the session to it opens, or for up to about a second after the last one. When a connection attempt ends before WinDivert takes its SYN, tamamo drops the next SYN from that attempt's local port to that address, if it comes within 21 seconds, the time in which Windows sends a SYN again. When the socket of an attempt closes before tamamo reads its local port, tamamo drops every SYN to that address that no running attempt sent, for about one second after it sees the close, or until WinDivert leaves the address when it starts to leave before that second ends. tamamo also drops a SYN to the address that no running attempt sent when a quarter of a second or more has passed since WinDivert took it, when tamamo reads it or just before tamamo sends it on. In these cases, Windows sends a dropped SYN of another program again, after one to three seconds depending on the host's settings. Usually this happens once, but while the program stays paused or slowed down, it can happen to every SYN to that address.
* Several programs can use `tcp_syn` at the same time: each one takes its own WinDivert priority and sends the SYNs of the others on to them, except while it drops the SYNs to an address as described above. Only a program that runs as administrator can take a priority, so other accounts can't block `tcp_syn`.
