#pragma once
/* What malum-share does to put LAN ports and the USB-C network port on one bridge, as a list of commands with the
 * way back. No system calls: host-tested (tests/share_driver.cpp).
 * Nothing here is stored: a restart always ends the bridge. */
#include <functional>
#include <string>
#include <vector>

namespace malum::share {

inline constexpr const char *kBridge = "bridge77"; /* only this program uses the number */

enum class Kind { kLan, kUsb, kWifi /* the board's own network */, kOther };
struct Port {
    std::string name;
    Kind kind = Kind::kOther;
    bool link = false;    /* a cable with something at the other end */
    bool dhcp = false;    /* its network service gets its address by DHCP */
    bool address = false; /* it has an IPv4 address other than a self-assigned one */
    std::string mac;
};

using Command = std::vector<std::string>; /* program and arguments, never a shell line */
struct Step {
    Command run, undo; /* undo may be empty */
};
struct Plan {
    std::string error; /* why there is no plan */
    std::vector<Step> steps;
};

/* Takes the link away from the computer on the USB-C cable for three seconds, so that it asks for an address again.
 * Without it a Mac keeps the router's address as its default route after the bridge has gone, and is offline. */
inline std::vector<Command> replug(const std::string &usb) {
    return {{"/sbin/ifconfig", usb, "down"}, {"/bin/sleep", "3"}, {"/sbin/ifconfig", usb, "up"}};
}

inline Plan plan_bridge(const std::vector<Port> &ports, bool exists) {
    const auto refuse = [](std::string why) { return Plan{std::move(why), {}}; };
    if (exists) return refuse("the bridge is already on");
    std::vector<const Port *> members;
    const Port *uplink = nullptr;
    size_t lan = 0, usb = 0;
    for (const Port &p : ports) {
        if (p.kind == Kind::kOther) continue;
        if (p.kind == Kind::kWifi && p.address)
            return refuse(p.name + " has an address from a router; it is not the board's own network");
        /* the way back asks for DHCP again, which would replace an address set by hand */
        if (!p.dhcp) return refuse(p.name + " does not use DHCP; its address would be lost");
        members.push_back(&p);
        lan += p.kind == Kind::kLan, usb += p.kind == Kind::kUsb;
        if (p.kind != Kind::kLan || !p.link || !p.address) continue;
        /* macOS's bridge has no spanning tree: two ways into one network would send its broadcasts round for ever */
        if (uplink)
            return refuse(uplink->name + " and " + p.name +
                          " both have an address from a router; unplug one of them");
        uplink = &p;
    }
    if (!lan) return refuse("no LAN port found");
    if (!usb) return refuse("no USB-C network port found");

    const std::string ifconfig = "/sbin/ifconfig", ipconfig = "/usr/sbin/ipconfig", b = kBridge;
    Plan plan;
    plan.steps.push_back({{ifconfig, b, "create"}, {ifconfig, b, "destroy"}});
    /* with the address of the port that had the lease the router gives the same IP address again */
    if (uplink) plan.steps.push_back({{ifconfig, b, "lladdr", uplink->mac}, {}});
    for (const Port *p : members)
        plan.steps.push_back({{ifconfig, b, "addm", p->name}, {ifconfig, b, "deletem", p->name}});
    for (const Port *p : members)
        plan.steps.push_back({{ipconfig, "set", p->name, "NONE"}, {ipconfig, "set", p->name, "DHCP"}});
    plan.steps.push_back({{ifconfig, b, "up"}, {}});
    plan.steps.push_back({{ipconfig, "set", b, "DHCP"}, {ipconfig, "set", b, "NONE"}});
    for (const Port *p : members)
        if (p->kind == Kind::kUsb)
            for (const Command &c : replug(p->name))
                plan.steps.push_back({c, c.back() == "down" ? Command{ifconfig, p->name, "up"} : Command{}});
    return plan;
}

using Run = std::function<bool(const Command &)>;

/* The way back of the first `count` steps, last one first. Goes on after a failure; false if there was one. */
inline bool undo(const Plan &plan, size_t count, const Run &run) {
    bool ok = true;
    while (count) {
        const Command &c = plan.steps[--count].undo;
        if (!c.empty() && !run(c)) ok = false;
    }
    return ok;
}

/* All steps, or none: a failure takes the earlier ones back. */
inline bool carry_out(const Plan &plan, const Run &run) {
    for (size_t i = 0; i < plan.steps.size(); ++i)
        if (!run(plan.steps[i].run)) {
            (void)undo(plan, i, run);
            return false;
        }
    return true;
}

/* Ends a bridge that an earlier run made: `members` are what the bridge itself lists, `usb` the USB-C ports. */
inline std::vector<Command> plan_off(const std::vector<std::string> &members,
                                     const std::vector<std::string> &usb) {
    std::vector<Command> out{{"/usr/sbin/ipconfig", "set", kBridge, "NONE"}};
    for (const std::string &m : members)
        out.push_back({"/sbin/ifconfig", kBridge, "deletem", m});
    out.push_back({"/sbin/ifconfig", kBridge, "destroy"});
    for (const std::string &m : members)
        out.push_back({"/usr/sbin/ipconfig", "set", m, "DHCP"});
    for (const std::string &u : usb)
        for (const Command &c : replug(u))
            out.push_back(c);
    return out;
}

/* The members in the output of "ifconfig bridge77": lines "member: en3 flags=...". */
inline std::vector<std::string> members_of(const std::string &text) {
    std::vector<std::string> out;
    for (size_t at = text.find("member: "); at != std::string::npos; at = text.find("member: ", at)) {
        at += 8;
        const size_t end = text.find_first_of(" \t\n", at);
        std::string name = text.substr(at, end == std::string::npos ? end : end - at);
        if (!name.empty()) out.push_back(std::move(name));
    }
    return out;
}

} // namespace malum::share
