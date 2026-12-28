/* malum-share: puts the Q8B's LAN ports and its USB-C network port on one bridge, so that a computer on the USB-C
 * cable is in the same network as the LAN, and with it the board's own Wi-Fi. Root only, except for "status".
 * Nothing is stored: a restart ends it.
 *   malum-share status
 *   malum-share bridge on [SECONDS]   with SECONDS (10 to 3600): a trial that ends by itself
 *   malum-share bridge off
 *   malum-share wifi on [CHANNEL]     1 to 11 at 2.4 GHz, 6 if not given; 36, 40, 44 or 48 at 5 GHz with
 *                                     malum_q8b_wifi_country=DE. Needs the
 *                                     boot arguments malum_q8b_wifi=1 malum_q8b_wifi_ap=1. Name and password come
 *                                     from /var/root/malum-share.conf (malum_wifi_conf.hpp), never from here.
 *                                     With malum_q8b_wifi=2 instead of 1 the card is taken from macOS's Wi-Fi, some
 *                                     seconds each way; with 1 it stays on until the restart.
 *   malum-share wifi off              gives it back
 * Turn the Wi-Fi on before the bridge: the bridge takes the ports that are there when it starts.
 * Never connect both LAN ports to the same network while the bridge is on: nothing breaks that loop.
 * Build: clang++ -std=c++20 -O2 malum-share.cpp malum_wpa.cpp -framework IOKit -framework CoreFoundation \
 *            -framework SystemConfiguration -o malum-share
 */
#include <CoreFoundation/CoreFoundation.h>
#include <IOKit/IOKitLib.h>
#include <SystemConfiguration/SystemConfiguration.h>
#include <arpa/inet.h>
#include <errno.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <net/if_dl.h>
#include <net/if_media.h>
#include <signal.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/wait.h>
#include <unistd.h>

#include "../core/malum_wifi_q8b_abi.h"
#include "malum_share_plan.hpp"
#include "malum_wifi_conf.hpp"

extern char **environ;

namespace {

using namespace malum::share;

volatile sig_atomic_t g_stop = 0;
void stop(int) {
    g_stop = 1;
}

std::string text(CFTypeRef s) {
    char buf[256] = "";
    if (s && CFGetTypeID(s) == CFStringGetTypeID())
        (void)CFStringGetCString(static_cast<CFStringRef>(s), buf, sizeof(buf), kCFStringEncodingUTF8);
    return buf;
}

/* Which port it is, from the driver above the interface in the registry. */
Kind kind_of(io_registry_entry_t iface) {
    io_registry_entry_t at = iface;
    IOObjectRetain(at);
    Kind kind = Kind::kOther;
    for (int up = 0; up < 4 && kind == Kind::kOther; ++up) {
        io_registry_entry_t parent = IO_OBJECT_NULL;
        const kern_return_t r = IORegistryEntryGetParentEntry(at, kIOServicePlane, &parent);
        IOObjectRelease(at);
        at = IO_OBJECT_NULL;
        if (r != KERN_SUCCESS) break;
        at = parent;
        io_name_t name = "";
        if (IOObjectGetClass(at, name) != KERN_SUCCESS) break;
        if (!strcmp(name, "MalumQ8BEthernet")) kind = Kind::kLan;
        if (!strcmp(name, MWQ_SERVICE)) kind = Kind::kWifi;
        if (!strncmp(name, "AppleUSBDeviceNCM", 17)) kind = Kind::kUsb;
    }
    if (at) IOObjectRelease(at);
    return kind;
}

/* The ports whose service in the current network set uses DHCP, or that have no service at all. */
bool uses_dhcp(CFArrayRef services, const std::string &bsd) {
    for (CFIndex i = 0; services && i < CFArrayGetCount(services); ++i) {
        const auto service = static_cast<SCNetworkServiceRef>(CFArrayGetValueAtIndex(services, i));
        const SCNetworkInterfaceRef iface = SCNetworkServiceGetInterface(service);
        if (!iface || text(SCNetworkInterfaceGetBSDName(iface)) != bsd) continue;
        const SCNetworkProtocolRef ip = SCNetworkServiceCopyProtocol(service, kSCNetworkProtocolTypeIPv4);
        if (!ip) continue;
        const CFDictionaryRef conf = SCNetworkProtocolGetConfiguration(ip);
        const bool dhcp = conf && text(CFDictionaryGetValue(conf, kSCPropNetIPv4ConfigMethod)) == "DHCP";
        CFRelease(ip);
        if (!dhcp) return false;
    }
    return true;
}

bool has_link(const std::string &bsd) {
    const int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return false;
    ifmediareq req{};
    strlcpy(req.ifm_name, bsd.c_str(), sizeof(req.ifm_name));
    const bool up =
        !ioctl(fd, SIOCGIFMEDIA, &req) && (req.ifm_status & IFM_AVALID) && (req.ifm_status & IFM_ACTIVE);
    close(fd);
    return up;
}

/* The driver as an access point; null without it, or for anybody but root. */
io_connect_t open_wifi() {
    const io_service_t service =
        IOServiceGetMatchingService(kIOMainPortDefault, IOServiceMatching(MWQ_SERVICE));
    io_connect_t c = IO_OBJECT_NULL;
    if (service && IOServiceOpen(service, mach_task_self(), 0, &c) != KERN_SUCCESS) c = IO_OBJECT_NULL;
    if (service) IOObjectRelease(service);
    return c;
}

bool wifi_state(io_connect_t c, mwq_ap_state &s) {
    size_t n = sizeof(s);
    return IOConnectCallStructMethod(c, MWQ_AP_STATE, nullptr, 0, &s, &n) == KERN_SUCCESS && n == sizeof(s) &&
           s.abi == MWQ_ABI;
}

/* Only our own network may join the bridge. The same driver can be a station in somebody else's. */
bool own_network_on() {
    const io_connect_t c = open_wifi();
    if (!c) return false;
    mwq_ap_state s{};
    const bool on = wifi_state(c, s) && s.on;
    IOServiceClose(c);
    return on;
}

std::vector<Port> find_ports() {
    std::vector<Port> ports;
    io_iterator_t it = IO_OBJECT_NULL;
    if (IOServiceGetMatchingServices(kIOMainPortDefault, IOServiceMatching("IOEthernetInterface"), &it))
        return ports;
    const SCPreferencesRef prefs = SCPreferencesCreate(nullptr, CFSTR("malum-share"), nullptr);
    const CFArrayRef services = prefs ? SCNetworkServiceCopyAll(prefs) : nullptr;
    while (const io_object_t o = IOIteratorNext(it)) {
        Port p;
        const CFTypeRef name = IORegistryEntryCreateCFProperty(o, CFSTR("BSD Name"), nullptr, 0);
        p.name = text(name);
        if (name) CFRelease(name);
        p.kind = kind_of(o);
        IOObjectRelease(o);
        if (p.kind == Kind::kWifi && !own_network_on()) p.kind = Kind::kOther;
        if (p.name.empty() || p.kind == Kind::kOther) continue;
        p.link = has_link(p.name);
        p.dhcp = services && uses_dhcp(services, p.name);
        ports.push_back(p);
    }
    IOObjectRelease(it);
    if (services) CFRelease(services);
    if (prefs) CFRelease(prefs);

    ifaddrs *all = nullptr;
    if (getifaddrs(&all)) return {};
    for (const ifaddrs *a = all; a; a = a->ifa_next)
        for (Port &p : ports) {
            if (!a->ifa_addr || p.name != a->ifa_name) continue;
            if (a->ifa_addr->sa_family == AF_INET) {
                const uint32_t ip =
                    ntohl(reinterpret_cast<const sockaddr_in *>(a->ifa_addr)->sin_addr.s_addr);
                if (ip >> 16 != 0xa9feu) p.address = true;
            } else if (a->ifa_addr->sa_family == AF_LINK) {
                const auto *dl = reinterpret_cast<const sockaddr_dl *>(a->ifa_addr);
                if (dl->sdl_alen != 6) continue;
                const auto *m = reinterpret_cast<const uint8_t *>(LLADDR(dl));
                char mac[18];
                snprintf(mac, sizeof(mac), "%02x:%02x:%02x:%02x:%02x:%02x", m[0], m[1], m[2], m[3], m[4],
                         m[5]);
                p.mac = mac;
            }
        }
    freeifaddrs(all);
    return ports;
}

/* Runs a program; with `out` its standard output is kept. */
bool run(const Command &c, std::string *out = nullptr) {
    std::vector<char *> argv;
    for (const std::string &a : c)
        argv.push_back(const_cast<char *>(a.c_str()));
    argv.push_back(nullptr);
    int fds[2] = {-1, -1};
    posix_spawn_file_actions_t actions;
    if (posix_spawn_file_actions_init(&actions)) return false;
    if (out) {
        if (pipe(fds)) {
            posix_spawn_file_actions_destroy(&actions);
            return false;
        }
        posix_spawn_file_actions_adddup2(&actions, fds[1], STDOUT_FILENO);
        posix_spawn_file_actions_addclose(&actions, fds[0]);
        posix_spawn_file_actions_addclose(&actions, fds[1]);
    }
    pid_t pid = 0;
    const int err = posix_spawn(&pid, argv[0], &actions, nullptr, argv.data(), environ);
    posix_spawn_file_actions_destroy(&actions);
    if (out) {
        close(fds[1]);
        char buf[1024];
        for (ssize_t n; !err && (n = read(fds[0], buf, sizeof(buf))) != 0;) {
            if (n > 0)
                out->append(buf, static_cast<size_t>(n));
            else if (errno != EINTR)
                break;
        }
        close(fds[0]);
    }
    int status = -1;
    if (!err)
        while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {
        }
    const bool ok = !err && WIFEXITED(status) && !WEXITSTATUS(status);
    if (!ok && !out) {
        fprintf(stderr, "malum-share: failed:");
        for (const std::string &a : c)
            fprintf(stderr, " %s", a.c_str());
        fputc('\n', stderr);
    }
    return ok;
}
bool run_plain(const Command &c) {
    return run(c);
}

bool bridge_text(std::string &out) {
    return if_nametoindex(kBridge) && run({"/sbin/ifconfig", kBridge}, &out);
}

const char *kind_name(Kind k) {
    return k == Kind::kLan ? "LAN" : k == Kind::kUsb ? "USB-C" : "Wi-Fi";
}

void wifi_status() {
    const io_connect_t c = open_wifi();
    if (!c) return;
    mwq_ap_state s{};
    if (wifi_state(c, s))
        printf("wifi %s: %u stations now; joined %u, refused %u (last status %u), wrong password %u; "
               "searches %u, received %u, sent %u, dropped %u\n",
               s.on ? "on" : "off", s.stations, s.joined, s.refused, s.status, s.wrong_password, s.probes,
               s.received, s.sent, s.dropped);
    IOServiceClose(c);
}

int wifi_on(uint32_t channel) {
    constexpr const char *kPath = "/var/root/malum-share.conf";
    malum::wifi_conf::Config conf;
    if (const char *why = malum::wifi_conf::load(kPath, 0, conf)) {
        fprintf(stderr, "malum-share: %s: %s\n", kPath, why);
        return 1;
    }
    mwq_ap_start start{};
    start.ssid_len = static_cast<uint32_t>(conf.ssid_len);
    start.channel = channel;
    memcpy(start.ssid, conf.ssid, conf.ssid_len);
    memcpy(start.pmk, conf.pmk, sizeof(start.pmk));
    malum::wpa::wipe(&conf, sizeof(conf));
    int rc = 1;
    const io_connect_t c = open_wifi();
    mwq_ap_state s{};
    if (!c || !wifi_state(c, s))
        fputs("malum-share: no access point driver (boot arguments malum_q8b_wifi=1 malum_q8b_wifi_ap=1)\n",
              stderr);
    else if (s.on)
        puts("the Wi-Fi is already on"), rc = 0;
    else if (const kern_return_t r =
                 IOConnectCallStructMethod(c, MWQ_AP_START, &start, sizeof(start), nullptr, nullptr))
        fprintf(stderr, "malum-share: the card did not start the network (0x%08x)\n",
                static_cast<unsigned>(r));
    else
        puts("the Wi-Fi is on"), rc = 0;
    malum::wpa::wipe(&start, sizeof(start));
    if (c) IOServiceClose(c);
    return rc;
}

int wifi_off() {
    const io_connect_t c = open_wifi();
    mwq_ap_state s{};
    int rc = 1;
    if (!c || !wifi_state(c, s) || !s.on)
        puts("the Wi-Fi is off"), rc = 0;
    else if (const kern_return_t r = IOConnectCallStructMethod(c, MWQ_AP_STOP, nullptr, 0, nullptr, nullptr))
        fprintf(
            stderr,
            "malum-share: the network did not stop (0x%08x); with malum_q8b_wifi=1 only a restart ends it\n",
            static_cast<unsigned>(r));
    else
        puts("the Wi-Fi is off"), rc = 0;
    if (c) IOServiceClose(c);
    return rc;
}

int status() {
    for (const Port &p : find_ports())
        printf("%s %s link=%s address=%s dhcp=%s\n", p.name.c_str(), kind_name(p.kind), p.link ? "yes" : "no",
               p.address ? "yes" : "no", p.dhcp ? "yes" : "no");
    std::string text;
    printf("bridge %s", bridge_text(text) ? "on:" : "off");
    for (const std::string &m : members_of(text))
        printf(" %s", m.c_str());
    putchar('\n');
    wifi_status();
    return 0;
}

int bridge_off() {
    std::string text;
    if (!if_nametoindex(kBridge)) {
        puts("the bridge is off");
        return 0;
    }
    if (!bridge_text(text)) {
        fprintf(stderr, "malum-share: cannot read %s\n", kBridge);
        return 1;
    }
    std::vector<std::string> usb;
    for (const Port &p : find_ports())
        if (p.kind == Kind::kUsb) usb.push_back(p.name);
    bool ok = true;
    for (const Command &c : plan_off(members_of(text), usb))
        if (!run(c)) ok = false;
    puts(ok ? "the bridge is off"
            : "the bridge is off, but not every step worked; a restart restores the ports");
    return ok ? 0 : 1;
}

int bridge_on(unsigned seconds) {
    /* the terminal may hang off the port that is about to lose its address */
    signal(SIGHUP, SIG_IGN);
    signal(SIGPIPE, SIG_IGN);
    struct sigaction action {};
    action.sa_handler = stop;
    sigaction(SIGINT, &action, nullptr);
    sigaction(SIGTERM, &action, nullptr);

    const Plan plan = plan_bridge(find_ports(), if_nametoindex(kBridge) != 0);
    if (!plan.error.empty()) {
        fprintf(stderr, "malum-share: %s\n", plan.error.c_str());
        return 1;
    }
    if (!carry_out(plan, run_plain)) return 1;
    puts("the bridge is on");
    fflush(stdout);
    if (!seconds) return 0;
    for (unsigned left = seconds; left && !g_stop; --left)
        sleep(1);
    return bridge_off();
}

int usage() {
    fputs("usage: malum-share status | bridge on [SECONDS] | bridge off | wifi on [CHANNEL] | wifi off\n",
          stderr);
    return 64;
}

} // namespace

/* A whole number from `low` to `high`, or 0. */
unsigned number(const char *text, unsigned low, unsigned high) {
    char *end = nullptr;
    const unsigned long v = strtoul(text, &end, 10);
    return end != text && !*end && v >= low && v <= high ? static_cast<unsigned>(v) : 0;
}

int main(int argc, char **argv) {
    const std::string a = argc > 1 ? argv[1] : "", b = argc > 2 ? argv[2] : "";
    if (argc == 2 && a == "status") return status();
    const bool bridge = a == "bridge", wifi = a == "wifi", on = b == "on";
    if (!(bridge || wifi) || !(on || b == "off") || argc > (on ? 4 : 3)) return usage();
    unsigned value = wifi ? 6 : 0; /* the channel, or how long */
    if (argc == 4 && !(value = wifi ? number(argv[3], 1, 48) : number(argv[3], 10, 3600))) return usage();
    if (geteuid()) {
        fputs("malum-share: run it as root\n", stderr);
        return 77;
    }
    return wifi ? (on ? wifi_on(value) : wifi_off()) : on ? bridge_on(value) : bridge_off();
}
