package com.lcs.tproxy.inject;

import com.lcs.tproxy.model.Profile;
import com.lcs.tproxy.model.Store;
import com.lcs.tproxy.root.Root;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/** Text-level checks for the root.sh policy matrix. No device or root shell needed. */
public final class RootPolicyTest {
    private static int checks;
    private static int failed;

    public static void main(String[] args) {
        localBlockOrder();
        dnsBlockOnly();
        forwardDnsAfterLan();
        v6LocalDnsAfterUid();
        forwardBlockV4();
        v6BlockFilter();
        exemptionShapes();
        policyHelpers();
        System.out.println("root-policy checks=" + checks + " failed=" + failed);
        if (failed > 0) System.exit(1);
    }

    private static Store.Settings settings(boolean rootUdp, boolean dnsHijack) {
        Store.Settings s = new Store.Settings();
        s.rootProxyLocal = true;
        s.rootHotspot = true;
        s.rootUdp = rootUdp;
        s.dnsHijack = dnsHijack;
        s.proxyIfs = new ArrayList<String>(Arrays.asList("*"));
        return s;
    }

    private static String script(Store.Settings s, Profile p) {
        return script(s, p, "proxy");
    }

    private static String script(Store.Settings s, Profile p, String v6) {
        return Root.script(null, s, s.proxyIfs, 12345, 10808, 10000, v6, p);
    }

    private static String section(String sh, String start, String end) {
        int a = sh.indexOf(start);
        int b = sh.indexOf(end, a + 1);
        if (a < 0 || b < 0) return "";
        return sh.substring(a, b);
    }

    private static void ok(boolean cond, String what) {
        checks++;
        if (!cond) {
            failed++;
            System.out.println("FAIL  " + what);
        }
    }

    private static void localBlockOrder() {
        Store.Settings s = settings(false, true);
        String sh = script(s, null);
        String sec = section(sh, "-N TP_LOCAL_BLOCK", "-I OUTPUT 1 -j TP_LOCAL_BLOCK");
        int firstRule = sec.indexOf("-A TP_LOCAL_BLOCK");
        int firstEnd = firstRule < 0 ? -1 : sec.indexOf('\n', firstRule);
        String first = firstRule < 0 || firstEnd < 0 ? "" : sec.substring(firstRule, firstEnd);
        int mark = sec.indexOf("-m mark --mark 1/0xffffffff -j RETURN");
        int dns = sec.indexOf("-p udp --dport 53 -j RETURN");
        int fallback = sec.indexOf("-p udp -j REJECT");
        ok(first.contains("-m mark --mark 1/0xffffffff -j RETURN"),
                "T1 mark 1 exemption is the first filter rule");
        ok(mark >= 0, "T1 mark 1 exemption exists");
        ok(dns >= 0, "T1 DNS 53 explicit return exists");
        ok(mark < fallback, "T1 mark 1 exemption precedes UDP fallback REJECT");
        ok(dns < fallback, "T1 DNS 53 return precedes UDP fallback REJECT");
    }

    private static void dnsBlockOnly() {
        Store.Settings s = settings(true, false);
        String sh = script(s, null);
        String sec = section(sh, "-N TP_LOCAL_BLOCK", "-I OUTPUT 1 -j TP_LOCAL_BLOCK");
        ok(sec.contains("-p udp --dport 53 -j REJECT"), "T1 DNS block rejects UDP 53");
        ok(!sec.contains("-p udp -j REJECT"), "T1 DNS-only block does not install generic UDP reject");
    }

    private static void forwardDnsAfterLan() {
        Store.Settings s = settings(true, true);
        String sh = script(s, null);
        String sec = section(sh, "-N TP_FORWARD_UDP", "-A PREROUTING -j TP_FORWARD_UDP");
        int lan = sec.indexOf("-d 10.0.0.0/8 -j RETURN");
        int dns = sec.indexOf("-p tcp --dport 53 -j TPROXY");
        ok(lan >= 0 && dns >= 0, "T9 forward private and DNS rules exist");
        ok(lan < dns, "T9 private DNS is exempted before DNS TPROXY");
    }

    private static void v6LocalDnsAfterUid() {
        Store.Settings s = settings(true, true);
        String sh = script(s, null);
        String sec = section(sh, "-N TP6_LOCAL", "-A OUTPUT -j TP6_LOCAL");
        int uid = sec.indexOf("-m owner --uid-owner $UID_APP");
        int dns = sec.indexOf("-p tcp --dport 53 -j MARK");
        ok(uid >= 0 && dns >= 0, "T10 v6 uid and DNS rules exist");
        ok(uid < dns, "T10 v6 uid exemption precedes DNS mark");
    }

    private static void forwardBlockV4() {
        Store.Settings s = settings(true, true);
        s.rootProxyLocal = false;
        s.rootHotspot = true;
        Profile p = new Profile();
        p.udpPolicy = Profile.UDP_BLOCK;
        p.quicPolicy = Profile.UDP_BLOCK;
        p.dnsPolicy = Profile.DNS_PROXY;
        String sh = script(s, p);
        String filter = section(sh, "-N TP_FWD_BLOCK", "-I FORWARD 1 -j TP_FWD_BLOCK");
        ok(filter.contains("-p udp --dport 53 -j RETURN"), "T2 hotspot v4 DNS proxy is exempted in filter");
        ok(filter.contains("-p udp --dport 443 -j REJECT"), "T2 hotspot v4 QUIC block is rejected in filter");
        ok(filter.contains("-p udp -j REJECT"), "T2 hotspot v4 UDP block is rejected in filter");
        int xray = filter.indexOf("-m mark --mark 255 -j RETURN");
        int marked = filter.indexOf("-m mark --mark 1/0xffffffff -j RETURN");
        ok(xray >= 0 && marked > xray, "T2 xray mark 255 exemption precedes mark 1");
        ok(sh.contains("try_reject") && sh.contains("TPX_REJECT=$REJECT_OK"),
                "T5 REJECT failure is reported separately from FAILED");
        ok(sh.contains("-I FORWARD 1 -j TP_FWD_BLOCK"), "T2 hotspot v4 block chain is hooked in FORWARD");
        String mangle = section(sh, "-N TP_FORWARD_UDP", "-A PREROUTING -j TP_FORWARD_UDP");
        ok(!mangle.contains("-p udp -j DROP") && !mangle.contains("--dport 443 -j DROP"),
                "T2 hotspot v4 mangle no longer silently DROPs");

        Store.Settings restricted = settings(true, true);
        restricted.rootProxyLocal = false;
        restricted.proxyIfs = new ArrayList<String>(Arrays.asList("wlan0"));
        String sh2 = script(restricted, p);
        ok(sh2.contains("-I FORWARD 1 -i wlan0 -j TP_FWD_BLOCK"),
                "T2 hotspot v4 block hook is limited to the hotspot iface");
        ok(sh2.contains("while iptables -w -t filter -S FORWARD | grep -q -- '-j TP_FWD_BLOCK'"),
                "T6 reset removes iface-qualified filter hooks");
    }

    private static void v6BlockFilter() {
        Store.Settings s = settings(true, true);
        s.rootProxyLocal = true;
        s.rootHotspot = true;
        Profile p = new Profile();
        p.udpPolicy = Profile.UDP_PROXY;
        p.quicPolicy = Profile.UDP_PROXY;
        p.dnsPolicy = Profile.DNS_PROXY;
        String sh = script(s, p, "block");
        String local = section(sh, "-N TP6_LOCAL_BLOCK", "-I OUTPUT 1 -j TP6_LOCAL_BLOCK");
        String forward = section(sh, "-N TP6_FWD_BLOCK", "-I FORWARD 1 -j TP6_FWD_BLOCK");
        int icmpLocal = local.indexOf("-p ipv6-icmp -j RETURN");
        int tcpLocal = local.indexOf("-p tcp -j REJECT");
        int udpLocal = local.indexOf("-p udp -j REJECT");
        ok(icmpLocal >= 0 && icmpLocal < tcpLocal && tcpLocal < udpLocal,
                "T3 local v6 filter passes ICMPv6 before TCP/UDP reject");
        int icmpFwd = forward.indexOf("-p ipv6-icmp -j RETURN");
        int tcpFwd = forward.indexOf("-p tcp -j REJECT");
        int udpFwd = forward.indexOf("-p udp -j REJECT");
        ok(icmpFwd >= 0 && icmpFwd < tcpFwd && tcpFwd < udpFwd,
                "T3 forward v6 filter passes ICMPv6 before TCP/UDP reject");
        String localMangle = section(sh, "-N TP6_LOCAL", "-A OUTPUT -j TP6_LOCAL");
        String fwdMangle = section(sh, "-N TP6_PRE", "-A PREROUTING -j TP6_PRE");
        ok(!localMangle.contains("-j DROP"), "T3 local v6 mangle no longer DROPs");
        ok(!fwdMangle.contains("-j DROP"), "T3 forward v6 mangle no longer DROPs");
        ok(!localMangle.contains("--dport 53 -j MARK"), "T3 blockV6 does not mark DNS for proxy");
        ok(!fwdMangle.contains("--dport 53 -j TPROXY"), "T3 blockV6 does not TPROXY DNS");
    }

    private static void exemptionShapes() {
        Store.Settings s = settings(true, true);
        s.bypassIfs = new ArrayList<String>(Arrays.asList("wlan9"));
        s.bypassPrivate = true;
        Profile p = new Profile();
        p.udpPolicy = Profile.UDP_BLOCK;
        p.quicPolicy = Profile.UDP_BLOCK;
        p.dnsPolicy = Profile.DNS_PROXY;
        String sh = script(s, p);
        String local = section(sh, "-N TP_LOCAL_BLOCK", "-I OUTPUT 1 -j TP_LOCAL_BLOCK");
        String forward = section(sh, "-N TP_FWD_BLOCK", "-I FORWARD 1 -j TP_FWD_BLOCK");
        ok(local.contains("-o wlan9 -j RETURN"), "T4 local exemption uses -o");
        ok(!local.contains("-i wlan9 -j RETURN"), "T4 local exemption has no -i");
        ok(local.contains("--uid-owner $UID_APP"), "T4 local exemption keeps uid-owner");
        ok(forward.contains("-i wlan9 -j RETURN"), "T4 forward exemption uses -i");
        ok(!forward.contains("-o wlan9 -j RETURN"), "T4 forward exemption has no -o");
        ok(!forward.contains("--uid-owner"), "T4 forward exemption has no uid-owner");
    }

    private static void policyHelpers() {
        Store.Settings off = settings(false, true);
        ok(Profile.UDP_BLOCK.equals(Root.udpPolicy(off, null)), "T12 rootUdp off is block");
        ok(Profile.UDP_BLOCK.equals(Root.quicPolicy(off, null)), "T12 rootUdp off is block for QUIC");

        Store.Settings on = settings(true, true);
        ok(Profile.UDP_PROXY.equals(Root.udpPolicy(on, null)), "T12 preview default is proxy");
        ok(Profile.DNS_PROXY.equals(Root.dnsPolicy(on, null)), "T12 preview DNS default is proxy");

        Profile p = new Profile();
        p.udpPolicy = Profile.UDP_DIRECT;
        p.quicPolicy = Profile.UDP_BLOCK;
        p.dnsPolicy = Profile.DNS_DIRECT;
        ok(Profile.UDP_DIRECT.equals(Root.udpPolicy(on, p)), "T12 profile UDP policy is used");
        ok(Profile.UDP_BLOCK.equals(Root.quicPolicy(on, p)), "T12 profile QUIC policy is used");
        ok(Profile.DNS_DIRECT.equals(Root.dnsPolicy(on, p)), "T12 profile DNS policy is used");
    }
}
