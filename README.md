# guix-compartments

A Guix channel for running isolated VMs on a Guix System host, in the spirit of Qubes OS: each guest ("compartment") is a regular `operating-system` plus a bit of metadata, declared in the host's configuration and run as a Shepherd service.

This is early. It's tested in a nested VM, and one real machine runs it so far: my ThinkPad, with a compartment for video calls. See [Limits](#limits).

Each compartment gets:

- **An ephemeral root** on a tmpfs. Only the state volume survives a restart, and a disposable compartment has none.
- **A read-only store** with the guest's own closure, shared from the host. A minimal guest sees about 240 store items, not the whole host store.
- **Its own place in the network**: none, or another compartment that routes for it.
- **An unprivileged VMM**: QEMU runs as a dedicated `compartments` user.

Guests boot in about 4 seconds on my laptop (Framework 13, Ryzen 7640U), and rolling the host back rolls them back with it.

## Channel Definition

```scheme
(cons* (channel
        (name 'compartments)
        (url "https://git.gofranz.com/franz/guix-compartments.git")
        ;; Enable signature verification
        (introduction
         (make-channel-introduction
          "9609ef9f365024d49ffccf64e7bc5d5a6b870f3f"
          (openpgp-fingerprint
           "0839 E2EF D7C3 9CB6 624E  5D45 1B34 18BA 5382 0C4C"))))
       %default-channels)
```

## Host Service

**Usage:**

```scheme
(use-modules (gnu)
             (compartments guest)
             (compartments services)
             (compartments vm))

;; Reaches the outside, and routes for the others
(define net
  (compartment
    (name "net")
    (memory 512)
    (upstream 'host)
    (operating-system
      (operating-system
        (inherit %base-guest)
        (host-name "net")))))

(define daily
  (compartment
    (name "daily")
    (memory 2048)
    (cpus 2)
    (upstream "net")
    (operating-system
      (operating-system
        (inherit %base-guest)
        (host-name "daily")
        (packages (cons my-package %base-packages))))))

;; In the host's operating-system
(service compartments-service-type
         (compartments-configuration
           (compartments (list net daily))))
```

`%base-guest` fills in the fields a guest doesn't care about, such as the bootloader. There are complete guests in [`examples/`](examples): a [browser for video calls](examples/call.tmpl), a [terminal with its own windows](examples/windows.tmpl) and a [headless development VM](examples/dev.tmpl).

**Service management:**

```bash
herd start daily     # Boot the guest
herd stop daily      # Shut it down
herd status daily    # Check status
```

Add yourself to the `compartments-display` group to do the same without root, and to use screens, files and the clipboard:

```bash
compartment open call                    # Start it if needed, and open its window
compartment start daily
compartment stop daily
compartment status daily
compartment copy-in term report.pdf      # Into ~/inbox in the guest
compartment copy-out term                # The guest's ~/outbox, into ~/Downloads/term
```

Each compartment with a screen also gets a desktop entry.

**`compartments-configuration` options:**

| Field | Default | Description |
| --- | --- | --- |
| `compartments` | `'()` | The compartments to run |
| `level` | `'med` | The [level](#levels) of every compartment that doesn't set its own |
| `role` | `'desktop` | `'admin`, a host without a network of its own, isn't built yet and is an error |

**`compartment` options:**

| Field | Default | Description |
| --- | --- | --- |
| `name` | (required) | Service name; lowercase letters, digits and hyphens |
| `operating-system` | (required) | The guest's system |
| `memory` | `1024` | MiB |
| `cpus` | `1` | Virtual CPUs |
| `state-size` | `"1G"` | Size of the state volume, or `#f` for a disposable compartment |
| `state-mount-point` | `"/home"` | Where the guest mounts it |
| `writable-store?` | `#f` | Let the guest add to its [store](#writable-store) |
| `upstream` | `#f` | `#f` (no network), `'host`, or the name of another compartment |
| `firewall-rules` | `#f` | nftables rules its upstream enforces |
| `tunnel` | `#f` | Route downstreams through a tunnel only |
| `level` | `#f` | `'min`, `'med` or `'max`; `#f` takes the host's |
| `exceptions` | `'()` | Options this compartment may set against its level |
| `graphics` | `#f` | `#f` (headless), `#t` (the level picks), `'software` or `'accelerated` |
| `video?` | by level | Hardware video decode and encode; needs `'accelerated` |
| `display` | `'desktop` | `'desktop` for one window, `'windows` for one per app window |
| `sound?` | `#f` | Give the guest a sound card |
| `microphone?` | `#f` | Let that sound card record |
| `transfers` | by level | Files and clipboard: `'none`, `'explicit` or `'shared` |
| `usb-devices` | `'()` | USB devices the guest owns, as `"vendor:product"` |
| `vsock-cid` | `#f` | Vsock address, 3 or higher and unique; needed for SSH, transfers and `'windows` |
| `auto-start?` | `#t` | Start with the host |
| `idle-stop` | `#f` | Stop after this many minutes without a viewer; needs a screen |

## Levels

A level fills in the options you leave open, and turns some values into build errors:

| Option | `'min` | `'med` | `'max` |
| --- | --- | --- | --- |
| `graphics` (when `#t`) | `'accelerated` | `'software` | `'software` |
| `video?` | `#t` | `#f` | `#f` |
| `transfers` (with a screen) | `'shared` | `'explicit` | `'explicit` |
| Not allowed | - | `'accelerated`, `'windows` | also `video?`, `usb-devices`, `'shared` |

`'min` is for keeping things apart on a machine you otherwise trust. `'med` keeps the host's GPU and compositor away from guests. `'max` also keeps USB devices on the host.

The error names the compartment, the option and the fix:

```
compartment "call": graphics 'accelerated is not allowed at level med; set (level 'min) or (exceptions '(graphics))
```

## Networking

The upstream routes for its downstreams, answers their DNS, and keeps them apart: they reach what's upstream, not each other and not the router. `'host` is QEMU's user-mode network, and through it whatever the host can reach.

```scheme
;; Anything the rules don't accept is dropped, DNS included
(compartment
  (name "work")
  (upstream "net")
  (firewall-rules '("udp dport 53 accept"
                    "tcp dport { 80, 443 } accept"))
  ...)

;; A VPN gateway: downstream traffic leaves through wg0 or not at all
(compartment
  (name "vpn")
  (upstream "net")
  (tunnel (tunnel
           (interface "wg0")
           (name-server "10.8.0.1")))
  ...)
```

The guest sets up the tunnel itself, with `wireguard-service-type` for example. Keep the private key on the state volume, and set `(bootstrap-private-key? #f)`; the service would otherwise generate a key before the volume is mounted.

**SSH without a network:** add `vsock-ssh-service-type` next to `openssh-service-type`, set a `vsock-cid`, and connect from the host:

```bash
ssh -o ProxyCommand='socat - VSOCK-CONNECT:3:22' user@guest
```

## Graphics and Sound

- **`'software`** renders on the guest's CPU; the host only receives pixels, which is how Qubes does it.
- **`'accelerated`** renders on the host's GPU. That exposes the host's graphics stack, so keep it for guests you trust.
- **`video?`** adds the host's video engine: VP9 decode on Intel and AMD, H.264 encode on Intel. It needs a patched QEMU, which takes a while to build the first time. A 720p VP9 video in Chromium then costs QEMU 35% of a core instead of 53% (Radeon 760M).

Sound and microphone go through your session's PipeWire, and only while the window is open. Closing the window leaves the guest running, unless you set `idle-stop`. That one only looks for a viewer, so it also stops a guest that's still playing music.

### Per-app Windows

With `(display 'windows)`, each of the guest's windows becomes a window on your desktop, through [waypipe](https://gitlab.freedesktop.org/mstoeckl/waypipe) over vsock. Name the user and the command in the guest:

```scheme
(service window-session-service-type
         (window-session-configuration
           (user "term")
           (command (list (file-append foot "/bin/foot")))))
```

`compartment open term` runs the command, and the session ends when the command exits or its last window closes. The guest talks to your compositor and shares your clipboard this way, so it's for guests you trust too.

## Clipboard and Files

Both need a screen, a `vsock-cid` and an agent in the guest:

```scheme
(service transfers-service-type
         (transfers-configuration
           (user "term")))
```

**Files** always take a `compartment copy-in` or `copy-out` on the host; the guest can't start a copy. Nothing is replaced, links and special files are left out, and a copy is limited to 1 GiB.

**The clipboard** is text only, up to 1 MiB. In the viewer, `Ctrl+Shift+V` sends yours to the guest and `Ctrl+Shift+C` takes the guest's. With `'shared`, it also syncs when the window gets or loses focus. The guest needs a Wayland compositor with wlr-data-control, such as sway.

## USB Devices

```scheme
(usb-devices '("32ac:001c"))   ; lsusb shows the IDs
```

The host loses the device for as long as the guest runs. QEMU doesn't recover it after a suspend, so add `%resume-hook` from `(compartments services)`, which plugs it in again:

```scheme
(modify-services %desktop-services
  (elogind-service-type config =>
    (elogind-configuration
      (inherit config)
      (system-sleep-hook-files (list %resume-hook)))))
```

## Writable Store

With `(writable-store? #t)`, the guest runs its own build daemon on top of the shared store, so `guix shell` and friends work. What it adds stays on its state volume. Treat it as a cache: when the host is reconfigured and shared items disappear, the guest drops what it built on top of them. It also adds about two minutes of evaluation to each host reconfigure.

## Running Without the Host Service

A single compartment without links to others runs under your own user, and opens its own window:

```bash
COMPARTMENTS_RUNTIME_DIRECTORY=$XDG_RUNTIME_DIR/compartments \
COMPARTMENTS_STATE_DIRECTORY=$HOME/.local/state/compartments \
$(guix build -L . -e '(begin (use-modules (compartments vm))
                        (compartment-launcher (load "examples/call.tmpl")))')
```

## Threat Model

A compromised guest should stay a compromised guest: it can't read another compartment's data, reach the network except through its upstream, or change the host. This rests on the host itself, KVM, QEMU and virtiofsd, and on the guests' packages, which come from the host's channels.

Every option you turn on gives the guest something more to attack:

| Option | The guest can talk to |
| --- | --- |
| Any compartment | KVM, QEMU's virtio devices, virtiofsd |
| `upstream` | Its upstream's kernel; with `'host`, QEMU's network stack and whatever the host can reach |
| `graphics 'accelerated` | virglrenderer and the host's GPU driver, inside QEMU |
| `video?` | The host's video driver |
| `microphone?` | Your microphone, while a viewer or a window session is open |
| `display 'windows` | The host's waypipe and your compositor, clipboard included |
| `transfers` | The host's tar, on `copy-out`. With `'shared`, your clipboard on every focus |
| `usb-devices` | The device; the host's kernel handles it before and after |

Members of `compartments-display` can see, hear and type into every compartment, so treat that group like root over the guests.

Out of scope: malicious USB devices (they attack the host's kernel first), the host's kernel in the network path, side channels such as the page cache guests share, denial of service, and physical access.

## Limits

- **x86_64 and QEMU only.**
- **Little real use yet.** On real hardware I've run compartments with a screen, sound and a webcam. Networks of compartments, tunnels and the writable store are verified in a nested VM only.
- **The host still has the network.** No compartment owns a network card yet; the outermost one goes through the host.
- **Sound needs a screen** under the host service, since the two travel together.
- **The viewer stays open** on a frozen picture when its guest stops.

## Testing

```bash
# Unit tests for the levels, a few seconds
guix build -L . -f tests/levels.guile

# Isolation, firewall, tunnels, USB, sound and storage, about 5 minutes
guix build -L . -e '(lambda () ((@ (gnu tests) system-test-value)
                                (@ (compartments tests) %test-compartments)))'
```

The system tests boot a host in a VM, which boots the compartments, so they need nested KVM. The others are `%test-lifecycle`, `%test-software-graphics` and `%test-writable-store`.

## What's Next

The direction is Qubes, so the biggest gaps come first:

1. **A net compartment that owns the Wi-Fi card**, if it survives a suspend. Otherwise, a USB network adapter.
2. **A host without a network** (`(role 'admin)`), which gets its substitutes through a compartment. VPNs move into compartments too.
3. **Everyday apps in compartments**, and opening a risky file or link in a disposable one.
4. **App windows for untrusted guests**, as pixels only instead of waypipe.
5. **A compartment for USB**, so the host isn't the first to handle every device.

Next to that, I'm looking at moving the GPU work out of QEMU into its own process. A video call currently costs two to three CPU cores on the ThinkPad, and the battery notices.

## License

GPL-3.0-or-later, see [COPYING](COPYING).
