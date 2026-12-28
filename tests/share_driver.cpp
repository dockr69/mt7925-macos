/* malum-share's plan: what it refuses, the order, and that a failure at any step leaves nothing behind. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

#include <map>
#include <set>

#include "../tools/malum_share_plan.hpp"

using namespace malum::share;

#define CHECK(x)                                                                                             \
    do {                                                                                                     \
        if (!(x)) {                                                                                          \
            fprintf(stderr, "%s:%d: CHECK(%s)\n", __FILE__, __LINE__, #x);                                   \
            exit(1);                                                                                         \
        }                                                                                                    \
    } while (0)

namespace {

const std::vector<Port> kBoard = {{"en2", Kind::kLan, false, true, false, "02:00:00:00:00:02"},
                                  {"en3", Kind::kLan, true, true, true, "02:00:00:00:00:03"},
                                  {"en4", Kind::kUsb, true, true, false, "02:00:00:00:00:04"},
                                  {"en6", Kind::kOther, true, true, true, "02:00:00:00:00:06"}};

/* A little of what macOS does with the commands. */
struct System {
    bool bridge = false;
    std::string mac;
    std::set<std::string> members;
    std::map<std::string, std::string> method{
        {"en2", "DHCP"}, {"en3", "DHCP"}, {"en4", "DHCP"}, {"en6", "DHCP"}};
    bool usb_up = true, slept = false,
         fresh = true; /* fresh: the Mac's address is from the network it is in */
    size_t calls = 0, fail_at = SIZE_MAX;
    bool run(const Command &c) {
        if (calls++ == fail_at) return false;
        if (c[0] == "/usr/sbin/ipconfig") {
            CHECK(c.size() == 4 && c[1] == "set");
            if (c[2] == kBridge) CHECK(bridge);
            method[c[2]] = c[3];
            return true;
        }
        if (c[0] == "/bin/sleep") return slept = true;
        CHECK(c[0] == "/sbin/ifconfig");
        if (c[1] == "en4") {
            CHECK(c[2] == "up" || c[2] == "down");
            if (c[2] == "up" && !usb_up && slept) fresh = true;
            usb_up = c[2] == "up", slept = false;
            return true;
        }
        CHECK(c[1] == kBridge);
        if (c[2] == "addm" || c[2] == "deletem") fresh = false;
        if (c[2] == "create") {
            CHECK(!bridge);
            return bridge = true;
        }
        CHECK(bridge);
        if (c[2] == "destroy") bridge = false, members.clear(), method.erase(kBridge);
        if (c[2] == "addm") CHECK(members.insert(c[3]).second);
        if (c[2] == "deletem") CHECK(members.erase(c[3]) == 1);
        if (c[2] == "lladdr") mac = c[3];
        return true;
    }
    bool untouched() const {
        for (const auto &[name, how] : method)
            if (how != "DHCP") return false;
        return !bridge && members.empty() && usb_up;
    }
};

void on_and_off() {
    System s;
    const auto run = [&s](const Command &c) { return s.run(c); };
    const Plan plan = plan_bridge(kBoard, false);
    CHECK(plan.error.empty() && carry_out(plan, run));
    CHECK((s.members == std::set<std::string>{"en2", "en3", "en4"}));
    CHECK(s.fresh && s.usb_up);
    CHECK(s.mac == "02:00:00:00:00:03"); /* of the port with the lease */
    CHECK(s.method[kBridge] == "DHCP" && s.method["en3"] == "NONE" && s.method["en6"] == "DHCP");
    for (const Command &c :
         plan_off(members_of("bridge77: flags=8863<UP>\n\tmember: en2 flags=3<LEARNING>\n\tmember: en3 "
                             "flags=3<LEARNING>\n\tmember: en4 flags=3<LEARNING>\n"),
                  {"en4"}))
        CHECK(s.run(c));
    CHECK(s.untouched() && s.fresh);
}

void failures() {
    const Plan plan = plan_bridge(kBoard, false);
    for (size_t i = 0; i < plan.steps.size(); ++i) {
        System s;
        s.fail_at = i;
        CHECK(!carry_out(plan, [&s](const Command &c) { return s.run(c); }));
        CHECK(s.untouched());
    }
    /* the way back goes on after a failure, and says so */
    System s;
    const auto run = [&s](const Command &c) { return s.run(c); };
    CHECK(carry_out(plan, run));
    s.fail_at = s.calls;
    CHECK(!undo(plan, plan.steps.size(), run));
    CHECK(!s.bridge && s.method["en3"] == "DHCP");
}

void refusals() {
    CHECK(!plan_bridge(kBoard, true).error.empty());
    auto ports = kBoard;
    ports[1].dhcp = false;
    CHECK(plan_bridge(ports, false).steps.empty() &&
          plan_bridge(ports, false).error.find("en3") != std::string::npos);
    ports = kBoard; /* a loop */
    ports[0].link = ports[0].address = true;
    CHECK(plan_bridge(ports, false).error.find("en2 and en3") != std::string::npos);
    ports[0].address = false; /* a device that waits for an address */
    CHECK(plan_bridge(ports, false).error.empty());
    CHECK(!plan_bridge({kBoard[0], kBoard[1]}, false).error.empty());
    CHECK(!plan_bridge({kBoard[2], kBoard[3]}, false).error.empty());
    CHECK(!plan_bridge({}, false).error.empty());
}

void one_port() { /* no address to keep without a lease */
    auto lan = kBoard[1];
    lan.address = false;
    for (const Step &s : plan_bridge({lan, kBoard[2]}, false).steps)
        CHECK(s.run.size() < 3 || s.run[2] != "lladdr");
}

void own_wifi() { /* it joins the bridge, but is no LAN port and no uplink */
    auto ports = kBoard;
    ports.push_back({"en7", Kind::kWifi, true, true, false, "02:00:00:00:00:07"});
    size_t added = 0;
    for (const Step &s : plan_bridge(ports, false).steps)
        added += s.run.size() == 4 && s.run[2] == "addm" && s.run[3] == "en7";
    CHECK(added == 1);
    ports.back().address = true; /* a station in another network */
    CHECK(plan_bridge(ports, false).steps.empty() &&
          plan_bridge(ports, false).error.find("en7") != std::string::npos);
    CHECK(!plan_bridge({ports[2], ports[4]}, false).error.empty() &&
          !plan_bridge({ports[1], ports[4]}, false).error.empty());
}

void names() {
    CHECK(members_of("").empty() && members_of("bridge77: flags\n\tmember: ").empty());
    CHECK((members_of("\tmember: en9") == std::vector<std::string>{"en9"}));
}

} // namespace

int main() {
    on_and_off();
    failures();
    refusals();
    one_port();
    own_wifi();
    names();
    puts("share: OK");
}
