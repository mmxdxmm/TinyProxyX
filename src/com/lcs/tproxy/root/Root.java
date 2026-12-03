package com.lcs.tproxy.root;

import android.content.Context;

import com.lcs.tproxy.core.Bin;
import com.lcs.tproxy.model.Profile;
import com.lcs.tproxy.model.Store;

import java.io.File;
import java.io.FileOutputStream;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.NetworkInterface;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/** Root steering. Every traffic class is explicit: block, proxy or direct. */
public class Root {
    public static final int FW_MARK = 1;
    /** xray's own sockets carry this mark and bypass the local capture chains. */
    public static final int XRAY_MARK = 255;
    public static final int TABLE = 100;
    public static final int RULE_PREF = 100;
    private static final String UPLINK_SH =
            "UP=$(ip route show default 2>/dev/null | sed -n 's/.* dev \\([^ ]*\\).*/\\1/p' | head -n1)\n"
                    + "UP6=$(ip -6 route show default 2>/dev/null | sed -n 's/.* dev \\([^ ]*\\).*/\\1/p' | sort -u)\n";
    public static final String CH_LOCAL = "TP_LOCAL";
    public static final String CH_PRE = "TP_PRE";
    public static final String CH_UDP = "TP_UDP";
    public static final String CH_FORWARD_UDP = "TP_FORWARD_UDP";
    public static final String CH_LOOP = "TP_LOOP";
    public static final String CH6_LOCAL = "TP6_LOCAL";
    public static final String CH6_PRE = "TP6_PRE";
    public static final String CH6_UDP = "TP6_UDP";
    public static final String CH6_LOOP = "TP6_LOOP";
    /** 本机「禁用」策略的拒绝链：mangle 不能写 REJECT，所以禁用在 filter 里做 */
    private static final String CH_LOCAL_BLOCK = "TP_LOCAL_BLOCK";
    private static final String CH_FWD_BLOCK = "TP_FWD_BLOCK";
    private static final String CH6_LOCAL_BLOCK = "TP6_LOCAL_BLOCK";
    private static final String CH6_FWD_BLOCK = "TP6_FWD_BLOCK";
    private static final String[] CHAINS = {CH_LOCAL, CH_PRE, CH_UDP, CH_FORWARD_UDP, CH_LOOP,
            CH6_LOCAL, CH6_PRE, CH6_UDP, CH6_LOOP};
    /** filter 拒绝链与 hook：{命令, 挂载点, 链名}，reset/cleanup 共用，避免只清一半。 */
    private static final String[][] BLOCK_HOOKS = {
            {"iptables -w", "OUTPUT", CH_LOCAL_BLOCK},
            {"iptables -w", "FORWARD", CH_FWD_BLOCK},
            {"ip6tables -w", "OUTPUT", CH6_LOCAL_BLOCK},
            {"ip6tables -w", "FORWARD", CH6_FWD_BLOCK}
    };
    private static final String V4_LINK = "169.254.0.0/16";
    private static final String[] V4_PRIVATE = {"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", V4_LINK};
    private static final String[] V4_NEVER = {"127.0.0.0/8", "224.0.0.0/4", "255.255.255.255/32"};
    private static final String[] V6_NEVER = {"::1/128", "fe80::/10", "ff02::/16", "ff00::/8"};
    private static final String[] V6_PRIVATE = {"fc00::/7"};

    public static class Iface {
        public String name;
        public boolean up;
        public String addr;
        public boolean hotspot;
    }

    public static boolean hasRoot() {
        String out = Bin.runAndRead("su", "-c", "id");
        return out != null && out.contains("uid=0");
    }

    public static List<Iface> interfaces() {
        List<Iface> list = new ArrayList<Iface>();
        try {
            for (NetworkInterface ni : Collections.list(NetworkInterface.getNetworkInterfaces())) {
                if (ni.getName().equals("lo")) continue;
                Iface f = new Iface();
                f.name = ni.getName();
                f.up = ni.isUp();
                for (InetAddress a : Collections.list(ni.getInetAddresses())) {
                    if (a instanceof Inet4Address) {
                        f.addr = a.getHostAddress();
                        break;
                    }
                }
                f.hotspot = guessHotspot(ni.getName());
                list.add(f);
            }
        } catch (Exception ignored) {
        }
        Collections.sort(list, new java.util.Comparator<Iface>() {
            public int compare(Iface a, Iface b) { return a.name.compareTo(b.name); }
        });
        return list;
    }

    public static boolean guessHotspot(String n) {
        String s = n.toLowerCase();
        return s.startsWith("ap") || s.contains("softap") || s.contains("swlan")
                || s.startsWith("wlan1") || s.startsWith("br") || s.contains("rndis")
                || s.startsWith("usb") || s.startsWith("eth") || s.contains("wifi-direct") || s.startsWith("p2p");
    }

    public static List<String> hotspotIfaces() {
        List<String> out = new ArrayList<String>();
        for (Iface f : interfaces()) if (f.hotspot && f.up) out.add(f.name);
        return out;
    }

    public static List<String> effectiveIfs(Store.Settings s) {
        List<String> picked = new ArrayList<String>();
        for (String p : s.proxyIfs) if (p != null && p.length() > 0 && !picked.contains(p)) picked.add(p);
        boolean all = picked.isEmpty() || picked.contains("*");
        if (all) { picked.clear(); picked.add("*"); }
        if (s.rootHotspot) {
            for (String h : hotspotIfaces()) {
                if (!picked.contains(h)) {
                    if (all) break;
                    picked.add(h);
                }
            }
        }
        return picked;
    }

    public static boolean isAll(List<String> proxyIfs) { return proxyIfs.contains("*"); }

    /** One source of truth for the effective policy: root.sh and the log must never disagree. */
    public static String udpPolicy(Store.Settings s, Profile p) {
        return s.rootUdp
                ? (p == null ? Profile.UDP_PROXY : p.effectiveUdpPolicy())
                : Profile.UDP_BLOCK;
    }

    /** QUIC is its own policy; rootUdp only decides whether UDP is enabled at all. */
    public static String quicPolicy(Store.Settings s, Profile p) {
        return p == null ? udpPolicy(s, p) : p.effectiveQuicPolicy();
    }

    /** dnsHijack is the master switch; when off, every profile is treated as block. */
    public static String dnsPolicy(Store.Settings s, Profile p) {
        return s.dnsHijack
                ? (p == null ? Profile.DNS_PROXY : p.effectiveDnsPolicy())
                : Profile.DNS_BLOCK;
    }

    /** Legacy preview entry point: conservative defaults, never implicit direct. */
    public static String script(Context c, Store.Settings s, int redirectPort, int tproxyPort, int uid, String v6) {
        return script(c, s, effectiveIfs(s), redirectPort, tproxyPort, uid, v6);
    }

    public static String script(Context c, Store.Settings s, List<String> proxyIfs,
                                int redirectPort, int tproxyPort, int uid, String v6) {
        return script(c, s, proxyIfs, redirectPort, tproxyPort, uid, v6, null);
    }

    /** Main entry: all policies come from the selected profile. */
    public static String script(Context c, Store.Settings s, List<String> proxyIfs,
                                int redirectPort, int tproxyPort, int uid, String v6, Profile p) {
        /* UDP 与 QUIC 是两条策略：rootUdp 只做 UDP 总开关，QUIC 仍由 quicPolicy 决定。
         * 手动应用（p == null）保持老语义：开 = 代理，关 = 禁用。 */
        String udp = udpPolicy(s, p);
        String quic = quicPolicy(s, p);
        /* DNS 总开关：关掉后不论策略选什么都按禁用；开则交给 dnsPolicy（预览按代理） */
        String dns = dnsPolicy(s, p);
        boolean blockV6 = Profile.V6_BLOCK.equals(v6);
        boolean directV6 = Profile.V6_DIRECT.equals(v6);
        boolean proxyV6 = Profile.V6_PROXY.equals(v6);
        boolean local = s.rootProxyLocal;
        boolean forward = s.rootHotspot;
        boolean proxyUdp = proxy(udp) || proxy(quic) || proxy(dns);
        boolean needV6 = !directV6 && (local || forward);
        boolean needRoute4 = (local || forward) && proxyUdp;
        boolean needRoute6 = needV6 && (proxyV6 || proxy(dns));

        StringBuilder b = new StringBuilder();
        b.append("#!/system/bin/sh\nset +e\n");
        b.append("FAILED=0\nREJECT_OK=1\n");
        b.append("run() { \"$@\" || FAILED=1; }\n");
        /* REJECT 不是所有内核都编进去；失败只降级、不算整链失败，后面还有 DROP 兜底。 */
        b.append("try_reject() { \"$@\" || REJECT_OK=0; }\n");
        b.append("UID_APP=").append(uid).append("\nRDPORT=").append(redirectPort)
                .append("\nTPPORT=").append(tproxyPort).append("\n");
        reset(b);
        if (needRoute4) route(b, "ip", "0.0.0.0/0");
        if (needRoute6) route(b, "ip -6", "::/0");
        b.append(UPLINK_SH);
        /* 回显给 Java 侧对账：规则装到哪几张网卡、实际默认路由在哪张。
         * 只看退出码的话，网卡名对不上时每条 iptables 都成功，人却上不了网。 */
        b.append("echo \"TPX_UP=$UP\"\n");
        b.append("echo \"TPX_IFS=").append(join(proxyIfs)).append("\"\n");
        tuneConntrack(b, local || forward);

        if (local) {
            localV4(b, s, dns, udp, quic);
            localUdpV4(b, s, udp, quic, dns);
            if (proxyUdp) loopV4(b);
        }
        if (forward) {
            forwardV4(b, s, proxyIfs, dns);
            forwardUdpV4(b, s, proxyIfs, dns, udp, quic);
            forwardBlockV4(b, s, proxyIfs, dns, udp, quic);
        }
        if (needV6) {
            if (local) {
                localV6(b, s, blockV6, proxyV6, dns, udp, quic);
                if (proxyV6 || proxy(dns)) loopV6(b);
                localBlockV6(b, s, blockV6, dns, udp, quic);
            }
            if (forward) {
                forwardV6(b, s, proxyIfs, blockV6, proxyV6, dns, udp, quic);
                forwardBlockV6(b, s, proxyIfs, blockV6, dns, udp, quic);
            }
        }
        if (local || forward) verify(b, local, forward, needV6, proxyV6, proxy(dns),
                proxyUdp, needRoute4, needRoute6, proxyIfs,
                local && (block(udp) || block(quic) || block(dns)),
                forward && (block(udp) || block(quic) || block(dns)),
                local && needV6 && (blockV6 || block(udp) || block(quic) || block(dns)),
                forward && needV6 && (blockV6 || block(udp) || block(quic) || block(dns)));
        b.append("echo \"TPX_REJECT=$REJECT_OK\"\n");
        b.append("[ \"$FAILED\" -eq 0 ] && echo ROOT_APPLIED\n");
        b.append("[ \"$FAILED\" -ne 0 ] && echo ROOT_RULE_FAILED\n");
        return b.toString();
    }

    /**
     * conntrack 兜底。热点下每条被代理的连接在 nat/conntrack 里至少留两份记录
     * （客户端→原目标 被 REDIRECT 的那份、xray 出站的那份），内核默认
     * nf_conntrack_max 只按内存给了 1.6w~3.2w，TCP 的 ESTABLISHED 还要挂 5 天、
     * TIME_WAIT 挂 120 秒。客户端掉线、App 被杀、Wi-Fi 睡过去的连接不会发 FIN，
     * 记录就一直占着位置；表一满内核直接丢新 SYN，表现正是"老连接还能跑、
     * 新页面全是白屏"。这里只抬上限、只压 TIME_WAIT，不改已有语义。
     *
     * 两行都允许失败：部分内核不暴露这些节点（或只读），失败也不能让整条规则链回滚。
     */
    private static void tuneConntrack(StringBuilder b, boolean on) {
        if (!on) return;
        b.append("echo 65536 > /proc/sys/net/netfilter/nf_conntrack_max 2>/dev/null\n");
        b.append("echo 30 > /proc/sys/net/netfilter/nf_conntrack_tcp_timeout_time_wait 2>/dev/null\n");
    }

    private static boolean proxy(String p) { return Profile.UDP_PROXY.equals(p); }
    private static boolean direct(String p) { return Profile.UDP_DIRECT.equals(p); }
    private static boolean block(String p) { return Profile.UDP_BLOCK.equals(p); }

    private static String join(List<String> l) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < l.size(); i++) sb.append(i > 0 ? "," : "").append(l.get(i));
        return sb.toString();
    }

    private static void route(StringBuilder b, String ip, String net) {
        b.append("run ").append(ip).append(" rule add fwmark ").append(FW_MARK)
                .append(" lookup ").append(TABLE).append(" pref ").append(RULE_PREF).append("\n");
        b.append(ip).append(" route flush table ").append(TABLE).append(" 2>/dev/null\n");
        b.append("run ").append(ip).append(" route add local ").append(net)
                .append(" dev lo table ").append(TABLE).append("\n");
    }

    /* ------------------------------------------------------------ local IPv4 */

    private static void localV4(StringBuilder b, Store.Settings s, String dns, String udp, String quic) {
        b.append("run iptables -w -t nat -N ").append(CH_LOCAL).append("\n");
        /* 53 必须排在 uid 豁免之后：App 自己的 bootstrap DNS（以及 root shell 的解析）
         * 要能出真实网络，否则一旦劫持就是自环。私网同理先豁免，路由器 DNS 才不会被劫。 */
        localExemptions(b, "iptables -w -t nat", CH_LOCAL, s, V4_NEVER, V4_PRIVATE);
        dnsLocalTcp(b, CH_LOCAL, dns);
        ret(b, CH_LOCAL, "-p tcp --dport $RDPORT");
        ret(b, CH_LOCAL, "-p tcp --dport $TPPORT");
        redirect(b, CH_LOCAL, "");
        hook(b, "iptables -w -t nat", "OUTPUT", CH_LOCAL);
        localBlockV4(b, s, udp, quic, dns);
    }

    /** 本机「禁用」不再静默丢：filter 里回一个 ICMP/TA 拒绝，客户端立刻知道失败了。
     *  静默丢的表现是「转圈十秒然后超时」，用户只会以为网络坏了。
     *  豁免抄 nat 那份（mark 255 / App uid / root uid / 私网 / 旁路网卡），
     *  否则 App 自己和 xray 的回程也会被这条链打回去。 */
    private static void localBlockV4(StringBuilder b, Store.Settings s, String udp, String quic, String dns) {
        boolean any = block(udp) || block(quic) || block(dns);
        if (!any) return;
        b.append("run iptables -w -t filter -N ").append(CH_LOCAL_BLOCK).append("\n");
        /* 分流链把 53 标成 mark 1 送去 lo；这里必须第一条放行，
         * 否则会被下面的 UDP 兜底 REJECT 连坐。 */
        fw(b, "-A", "-m mark --mark " + FW_MARK + "/0xffffffff -j RETURN");
        localExemptions(b, "iptables -w -t filter", CH_LOCAL_BLOCK, s, V4_NEVER, V4_PRIVATE);
        /* 未禁用的 DNS/QUIC 要显式放行：nat/mangle 里 RETURN 的包会走到这里，
         * 若只靠「没有 REJECT 规则」放行，后面的 UDP 兜底仍可能把它们打死。 */
        if (!block(dns)) {
            fw(b, "-A", "-p udp --dport 53 -j RETURN");
            fw(b, "-A", "-p tcp --dport 53 -j RETURN");
        }
        if (!block(quic)) fw(b, "-A", "-p udp --dport 443 -j RETURN");
        /* 53 在 nat 里已经 RETURN（block 时不再 REDIRECT），这里才看得到原始 dport */
        if (block(dns)) {
            fw(b, "-A", "-p tcp --dport 53 -j REJECT --reject-with tcp-reset");
            fw(b, "-A", "-p udp --dport 53 -j REJECT --reject-with icmp-port-unreachable");
        }
        if (block(quic)) fw(b, "-A", "-p udp --dport 443 -j REJECT --reject-with icmp-port-unreachable");
        if (block(udp)) fw(b, "-A", "-p udp -j REJECT --reject-with icmp-port-unreachable");
        b.append("run iptables -w -t filter -I OUTPUT 1 -j ").append(CH_LOCAL_BLOCK).append("\n");
    }

    private static void localUdpV4(StringBuilder b, Store.Settings s, String udp, String quic, String dns) {
        b.append("run iptables -w -t mangle -N ").append(CH_UDP).append("\n");
        localExemptions(b, "iptables -w -t mangle", CH_UDP, s, V4_NEVER, V4_PRIVATE);
        udpLocalV4(b, CH_UDP, "-p udp --dport 53", dns);
        udpLocalV4(b, CH_UDP, "-p udp --dport 443", quic);
        udpLocalV4(b, CH_UDP, "-p udp", udp);
        hook(b, "iptables -w -t mangle", "OUTPUT", CH_UDP);
    }

    /** 本机链的公共豁免：xray/App/root 身份、永不代理段、旁路网卡、私网。
     *  OUTPUT 只能匹配 -o，绝不能出现 -i；forward 的另一半见 forwardExemptions。 */
    private static void localExemptions(StringBuilder b, String table, String chain,
                                        Store.Settings s, String[] never, String[] privateNets) {
        b.append("run ").append(table).append(" -A ").append(chain)
                .append(" -m mark --mark ").append(XRAY_MARK).append("/0xffffffff -j RETURN\n");
        b.append("run ").append(table).append(" -A ").append(chain)
                .append(" -m owner --uid-owner $UID_APP -j RETURN\n");
        b.append("run ").append(table).append(" -A ").append(chain)
                .append(" -m owner --uid-owner 0 -j RETURN\n");
        for (String n : never) {
            b.append("run ").append(table).append(" -A ").append(chain)
                    .append(" -d ").append(n).append(" -j RETURN\n");
        }
        for (String i : s.bypassIfs) {
            b.append("run ").append(table).append(" -A ").append(chain)
                    .append(" -o ").append(i).append(" -j RETURN\n");
        }
        if (s.bypassPrivate) {
            for (String n : privateNets) {
                b.append("run ").append(table).append(" -A ").append(chain)
                        .append(" -d ").append(n).append(" -j RETURN\n");
            }
        }
    }

    /** 热点转发链的公共豁免：只认 -i，不装 uid-owner；回程上行网卡必须先放行。 */
    private static void forwardExemptions(StringBuilder b, String table, String chain,
                                          Store.Settings s, String[] never, String[] privateNets) {
        b.append("run ").append(table).append(" -A ").append(chain).append(" -i lo -j RETURN\n");
        uplinkGuard(b, table, chain);
        for (String n : never) {
            b.append("run ").append(table).append(" -A ").append(chain)
                    .append(" -d ").append(n).append(" -j RETURN\n");
        }
        if (s.bypassPrivate) {
            for (String n : privateNets) {
                b.append("run ").append(table).append(" -A ").append(chain)
                        .append(" -d ").append(n).append(" -j RETURN\n");
            }
        }
        for (String i : s.bypassIfs) {
            b.append("run ").append(table).append(" -A ").append(chain)
                    .append(" -i ").append(i).append(" -j RETURN\n");
        }
    }

    private static void loopV4(StringBuilder b) {
        b.append("run iptables -w -t mangle -N ").append(CH_LOOP).append("\n");
        tproxy(b, CH_LOOP, "-i lo -m mark --mark " + FW_MARK + "/0xffffffff -p udp");
        hook(b, "iptables -w -t mangle", "PREROUTING", CH_LOOP);
    }

    /* ---------------------------------------------------------- forwarded IPv4 */

    private static void forwardV4(StringBuilder b, Store.Settings s, List<String> ifs, String dns) {
        b.append("run iptables -w -t nat -N ").append(CH_PRE).append("\n");
        forwardExemptions(b, "iptables -w -t nat", CH_PRE, s, V4_NEVER, V4_PRIVATE);
        /* DNS is handled in mangle for both protocols; never let nat REDIRECT it. */
        ret(b, CH_PRE, "-p tcp --dport 53");
        ret(b, CH_PRE, "-p tcp --dport $RDPORT");
        for (String i : ifs) if (!i.equals("*")) redirect(b, CH_PRE, "-i " + i);
        if (isAll(ifs)) redirect(b, CH_PRE, "");
        hook(b, "iptables -w -t nat", "PREROUTING", CH_PRE);
    }

    private static void forwardUdpV4(StringBuilder b, Store.Settings s, List<String> ifs,
                                     String dns, String udp, String quic) {
        b.append("run iptables -w -t mangle -N ").append(CH_FORWARD_UDP).append("\n");
        /* 内网 DNS 必须先按私网/旁路网卡豁免；否则客户端查 10.x/192.168.x 的路由器
         * 也会被 TPROXY 劫到代理，代理回源解析反而超时。 */
        forwardExemptions(b, "iptables -w -t mangle", CH_FORWARD_UDP, s, V4_NEVER, V4_PRIVATE);
        dnsForward(b, CH_FORWARD_UDP, ifs, dns);
        udpForward(b, CH_FORWARD_UDP, ifs, "-p udp --dport 443", quic);
        udpForward(b, CH_FORWARD_UDP, ifs, "-p udp", udp);
        hook(b, "iptables -w -t mangle", "PREROUTING", CH_FORWARD_UDP);
        b.append("run sh -c 'echo 1 > /proc/sys/net/ipv4/ip_forward'\n");
    }

    /** 热点 IPv4 禁用：mangle 只分流，拒绝统一放 filter 的 FORWARD 链。
     *  DNS/QUIC 仍按各自策略显式放行，避免「UDP 禁用」把代理 DNS 连坐。 */
    private static void forwardBlockV4(StringBuilder b, Store.Settings s, List<String> ifs,
                                       String dns, String udp, String quic) {
        boolean any = block(dns) || block(quic) || block(udp);
        if (!any) return;
        b.append("run iptables -w -t filter -N ").append(CH_FWD_BLOCK).append("\n");
        /* xray 自己的回程先放行，再放分流链打的 mark 1；两者都不能被兜底 REJECT 连坐。 */
        fw4(b, CH_FWD_BLOCK, "-A", "-m mark --mark 255 -j RETURN");
        fw4(b, CH_FWD_BLOCK, "-A", "-m mark --mark " + FW_MARK + "/0xffffffff -j RETURN");
        forwardExemptions(b, "iptables -w -t filter", CH_FWD_BLOCK, s, V4_NEVER, V4_PRIVATE);
        if (!block(dns)) {
            fw4(b, CH_FWD_BLOCK, "-A", "-p udp --dport 53 -j RETURN");
            fw4(b, CH_FWD_BLOCK, "-A", "-p tcp --dport 53 -j RETURN");
        } else {
            fw4(b, CH_FWD_BLOCK, "-A", "-p tcp --dport 53 -j REJECT --reject-with tcp-reset");
            fw4(b, CH_FWD_BLOCK, "-A", "-p udp --dport 53 -j REJECT --reject-with icmp-port-unreachable");
        }
        if (!block(quic)) fw4(b, CH_FWD_BLOCK, "-A", "-p udp --dport 443 -j RETURN");
        else fw4(b, CH_FWD_BLOCK, "-A", "-p udp --dport 443 -j REJECT --reject-with icmp-port-unreachable");
        if (block(udp)) fw4(b, CH_FWD_BLOCK, "-A", "-p udp -j REJECT --reject-with icmp-port-unreachable");
        for (String i : ifs) {
            b.append("run iptables -w -t filter -I FORWARD 1");
            if (!"*".equals(i)) b.append(" -i ").append(i);
            b.append(" -j ").append(CH_FWD_BLOCK).append("\n");
        }
    }

    /* ------------------------------------------------------------------- IPv6 */

    private static void localV6(StringBuilder b, Store.Settings s, boolean blockV6, boolean proxyV6,
                                String dns, String udp, String quic) {
        b.append("run ip6tables -w -t mangle -N ").append(CH6_LOCAL).append("\n");
        /* 和 v4 同序：App 自己和 root shell 的 DNS 必须先走 uid 豁免，
         * 否则会被 mark 1 送进 xray，导致 bootstrap DNS 自环。 */
        localExemptions(b, "ip6tables -w -t mangle", CH6_LOCAL, s, V6_NEVER, V6_PRIVATE);
        /* blockV6 是全拒：连 DNS 也不能先标 mark 1，否则 filter 的 mark1 豁免会把它放出去。 */
        if (!blockV6) dnsLocalV6(b, CH6_LOCAL, dns);
        if (proxyV6) {
            udpLocal(b, CH6_LOCAL, "-p udp --dport 443", quic);
            udpLocal(b, CH6_LOCAL, "-p udp", udp);
            mark(b, CH6_LOCAL, "-p tcp");
        }
        hook(b, "ip6tables -w -t mangle", "OUTPUT", CH6_LOCAL);
    }

    private static void loopV6(StringBuilder b) {
        b.append("run ip6tables -w -t mangle -N ").append(CH6_LOOP).append("\n");
        tproxy(b, CH6_LOOP, "-i lo -m mark --mark " + FW_MARK + "/0xffffffff -p tcp");
        tproxy(b, CH6_LOOP, "-i lo -m mark --mark " + FW_MARK + "/0xffffffff -p udp");
        hook(b, "ip6tables -w -t mangle", "PREROUTING", CH6_LOOP);
    }

    private static void forwardV6(StringBuilder b, Store.Settings s, List<String> ifs,
                                  boolean blockV6, boolean proxyV6, String dns, String udp, String quic) {
        b.append("run ip6tables -w -t mangle -N ").append(CH6_PRE).append("\n");
        forwardExemptions(b, "ip6tables -w -t mangle", CH6_PRE, s, V6_NEVER, V6_PRIVATE);
        if (!blockV6) dnsForwardV6(b, CH6_PRE, ifs, dns);
        if (proxyV6) {
            udpForward(b, CH6_PRE, ifs, "-p udp --dport 443", quic);
            udpForward(b, CH6_PRE, ifs, "-p udp", udp);
            tcpForward(b, CH6_PRE, ifs);
        }
        hook(b, "ip6tables -w -t mangle", "PREROUTING", CH6_PRE);
        b.append("run sh -c 'echo 1 > /proc/sys/net/ipv6/conf/all/forwarding'\n");
    }

    /** v6 本机/热点禁用：mangle 不写 DROP，filter 里拒绝 TCP/UDP，但 ICMPv6 必须放行。
     *  只拒绝 TCP/UDP 而不是 `-j REJECT` 全部，是为了 ND/RA/RS 还能走；
     *  否则热点客户端连 IPv6 链路都起不来，表现比「禁网」还怪。 */
    private static void localBlockV6(StringBuilder b, Store.Settings s, boolean blockV6,
                                     String dns, String udp, String quic) {
        boolean any = blockV6 || block(dns) || block(quic) || block(udp);
        if (!any) return;
        b.append("run ip6tables -w -t filter -N ").append(CH6_LOCAL_BLOCK).append("\n");
        if (blockV6) {
            fw6(b, CH6_LOCAL_BLOCK, "-A", "-p ipv6-icmp -j RETURN");
            fw6(b, CH6_LOCAL_BLOCK, "-A", "-m mark --mark 255 -j RETURN");
            fw6(b, CH6_LOCAL_BLOCK, "-A", "-m mark --mark " + FW_MARK + "/0xffffffff -j RETURN");
            fw6(b, CH6_LOCAL_BLOCK, "-A", "-p tcp -j REJECT --reject-with tcp-reset");
            fw6(b, CH6_LOCAL_BLOCK, "-A", "-p udp -j REJECT --reject-with icmp6-port-unreachable");
        } else {
            fw6(b, CH6_LOCAL_BLOCK, "-A", "-m mark --mark " + FW_MARK + "/0xffffffff -j RETURN");
            localExemptions(b, "ip6tables -w -t filter", CH6_LOCAL_BLOCK, s, V6_NEVER, V6_PRIVATE);
            if (!block(dns)) {
                fw6(b, CH6_LOCAL_BLOCK, "-A", "-p udp --dport 53 -j RETURN");
                fw6(b, CH6_LOCAL_BLOCK, "-A", "-p tcp --dport 53 -j RETURN");
            } else {
                fw6(b, CH6_LOCAL_BLOCK, "-A", "-p tcp --dport 53 -j REJECT --reject-with tcp-reset");
                fw6(b, CH6_LOCAL_BLOCK, "-A", "-p udp --dport 53 -j REJECT --reject-with icmp6-port-unreachable");
            }
            if (!block(quic)) fw6(b, CH6_LOCAL_BLOCK, "-A", "-p udp --dport 443 -j RETURN");
            else fw6(b, CH6_LOCAL_BLOCK, "-A", "-p udp --dport 443 -j REJECT --reject-with icmp6-port-unreachable");
            if (block(udp)) fw6(b, CH6_LOCAL_BLOCK, "-A", "-p udp -j REJECT --reject-with icmp6-port-unreachable");
        }
        b.append("run ip6tables -w -t filter -I OUTPUT 1 -j ").append(CH6_LOCAL_BLOCK).append("\n");
    }

    private static void forwardBlockV6(StringBuilder b, Store.Settings s, List<String> ifs,
                                       boolean blockV6, String dns, String udp, String quic) {
        boolean any = blockV6 || block(dns) || block(quic) || block(udp);
        if (!any) return;
        b.append("run ip6tables -w -t filter -N ").append(CH6_FWD_BLOCK).append("\n");
        if (blockV6) {
            fw6(b, CH6_FWD_BLOCK, "-A", "-p ipv6-icmp -j RETURN");
            fw6(b, CH6_FWD_BLOCK, "-A", "-m mark --mark 255 -j RETURN");
            fw6(b, CH6_FWD_BLOCK, "-A", "-m mark --mark " + FW_MARK + "/0xffffffff -j RETURN");
            forwardExemptions(b, "ip6tables -w -t filter", CH6_FWD_BLOCK, s, V6_NEVER, V6_PRIVATE);
            fw6(b, CH6_FWD_BLOCK, "-A", "-p tcp -j REJECT --reject-with tcp-reset");
            fw6(b, CH6_FWD_BLOCK, "-A", "-p udp -j REJECT --reject-with icmp6-port-unreachable");
        } else {
            fw6(b, CH6_FWD_BLOCK, "-A", "-m mark --mark 255 -j RETURN");
            fw6(b, CH6_FWD_BLOCK, "-A", "-m mark --mark " + FW_MARK + "/0xffffffff -j RETURN");
            forwardExemptions(b, "ip6tables -w -t filter", CH6_FWD_BLOCK, s, V6_NEVER, V6_PRIVATE);
            if (!block(dns)) {
                fw6(b, CH6_FWD_BLOCK, "-A", "-p udp --dport 53 -j RETURN");
                fw6(b, CH6_FWD_BLOCK, "-A", "-p tcp --dport 53 -j RETURN");
            } else {
                fw6(b, CH6_FWD_BLOCK, "-A", "-p tcp --dport 53 -j REJECT --reject-with tcp-reset");
                fw6(b, CH6_FWD_BLOCK, "-A", "-p udp --dport 53 -j REJECT --reject-with icmp6-port-unreachable");
            }
            if (!block(quic)) fw6(b, CH6_FWD_BLOCK, "-A", "-p udp --dport 443 -j RETURN");
            else fw6(b, CH6_FWD_BLOCK, "-A", "-p udp --dport 443 -j REJECT --reject-with icmp6-port-unreachable");
            if (block(udp)) fw6(b, CH6_FWD_BLOCK, "-A", "-p udp -j REJECT --reject-with icmp6-port-unreachable");
        }
        for (String i : ifs) {
            b.append("run ip6tables -w -t filter -I FORWARD 1");
            if (!"*".equals(i)) b.append(" -i ").append(i);
            b.append(" -j ").append(CH6_FWD_BLOCK).append("\n");
        }
    }

    /* --------------------------------------------------------------- policies */

    private static void dnsLocalTcp(StringBuilder b, String chain, String policy) {
        /* nat is not a filtering table: proxy hands TCP DNS to xray (redirect-in);
         * block 时这里必须 RETURN —— 否则包被 REDIRECT 改写了 dport，
         * filter 里的「53 → REJECT」就再也匹配不到原始的 53。 */
        if (proxy(policy)) redirect(b, chain, "--dport 53");
        else ret(b, chain, "-p tcp --dport 53");
    }

    private static void dnsLocalV6(StringBuilder b, String chain, String policy) {
        for (String proto : new String[]{"tcp", "udp"}) {
            String match = "-p " + proto + " --dport 53";
            if (proxy(policy)) { mark(b, chain, match); ret(b, chain, match); }
            else if (direct(policy)) ret(b, chain, match);
            /* block 交给 filter 的 TP6_LOCAL_BLOCK，mangle 不能 REJECT */
        }
    }

    private static void dnsForward(StringBuilder b, String chain, List<String> ifs, String policy) {
        for (String i : ifs) {
            String pre = i.equals("*") ? "" : "-i " + i + " ";
            for (String proto : new String[]{"tcp", "udp"}) {
                String match = pre + "-p " + proto + " --dport 53";
                if (proxy(policy)) tproxy(b, chain, match);
                else if (direct(policy)) ret(b, chain, match);
                /* block 交给 filter 的拒绝链，mangle 不写 DROP */
            }
        }
    }

    private static void dnsForwardV6(StringBuilder b, String chain, List<String> ifs, String policy) {
        dnsForward(b, chain, ifs, policy);
    }

    /** Local UDP policy: proxy uses mark+return; block is rejected in filter. */
    private static void udpLocal(StringBuilder b, String chain, String match, String policy) {
        if (proxy(policy)) { mark(b, chain, match); ret(b, chain, match); }
        else if (direct(policy)) ret(b, chain, match);
    }

    /** v4 本机版：禁用交给 filter 的 REJECT 链，mangle 里不加任何规则。 */
    private static void udpLocalV4(StringBuilder b, String chain, String match, String policy) {
        if (proxy(policy)) { mark(b, chain, match); ret(b, chain, match); }
        else if (direct(policy)) ret(b, chain, match);
    }

    /** Forward UDP policy: proxy uses TPROXY; block is rejected in filter. */
    private static void udpForward(StringBuilder b, String chain, List<String> ifs, String match, String policy) {
        for (String i : ifs) {
            String m = (i.equals("*") ? "" : "-i " + i + " ") + match;
            if (proxy(policy)) tproxy(b, chain, m);
            else if (direct(policy)) ret(b, chain, m);
        }
    }

    private static void tcpForward(StringBuilder b, String chain, List<String> ifs) {
        for (String i : ifs) {
            String m = (i.equals("*") ? "" : "-i " + i + " ") + "-p tcp";
            tproxy(b, chain, m);
        }
    }

    /* ------------------------------------------------------------------- utils */

    private static String cmd(String chain) {
        if (chain.startsWith("TP6")) return "ip6tables -w -t mangle";
        return chain.equals(CH_UDP) || chain.equals(CH_FORWARD_UDP) || chain.equals(CH_LOOP)
                ? "iptables -w -t mangle" : "iptables -w -t nat";
    }

    /** 上行网卡的 RETURN。v4 / v6 的默认路由可能不在同一张网卡上（Wi-Fi 跑 v6、蜂窝跑 v4
     *  这种组合很常见），只豁免 v4 那张的话，v6 回来的包会被当成"转发的流量"劫进 xray：
     *  节点是 v6-only 时，VMess 的 SYN-ACK 被 TPROXY 吃掉，DoH 两秒后 closed pipe。 */
    private static void uplinkGuard(StringBuilder b, String table, String chain) {
        b.append("[ -z \"$UP\" ] || run ").append(table).append(" -A ").append(chain)
                .append(" -i \"$UP\" -j RETURN\n");
        b.append("for u in $UP6; do [ -n \"$u\" ] && run ").append(table).append(" -A ")
                .append(chain).append(" -i \"$u\" -j RETURN; done\n");
    }

    private static void ret(StringBuilder b, String chain, String cond) {
        b.append("run ").append(cmd(chain)).append(" -A ").append(chain).append(' ')
                .append(cond.trim()).append(" -j RETURN\n");
    }

    private static void redirect(StringBuilder b, String chain, String cond) {
        String c = cond.trim();
        b.append("run ").append(cmd(chain)).append(" -A ").append(chain).append(" -p tcp")
                .append(c.length() == 0 ? "" : " " + c).append(" -j REDIRECT --to-ports $RDPORT\n");
    }

    private static void tproxy(StringBuilder b, String chain, String cond) {
        b.append("run ").append(cmd(chain)).append(" -A ").append(chain).append(' ')
                .append(cond.trim()).append(" -j TPROXY --on-port $TPPORT --tproxy-mark ")
                .append(FW_MARK).append("\n");
    }

    private static void mark(StringBuilder b, String chain, String cond) {
        b.append("run ").append(cmd(chain)).append(" -A ").append(chain).append(' ')
                .append(cond.trim()).append(" -j MARK --set-mark ").append(FW_MARK).append("\n");
    }

    private static void drop(StringBuilder b, String chain, String cond) {
        String c = cond.trim();
        b.append("run ").append(cmd(chain)).append(" -A ").append(chain)
                .append(c.length() == 0 ? "" : " " + c).append(" -j DROP\n");
    }

    /** filter 表专用（cmd() 只认 nat/mangle）：op 是 -A / -I */
    private static void fw(StringBuilder b, String op, String rule) {
        fw4(b, CH_LOCAL_BLOCK, op, rule);
    }

    private static void fw4(StringBuilder b, String chain, String op, String rule) {
        filterRule(b, "iptables -w", chain, op, rule);
    }

    private static void fw6(StringBuilder b, String chain, String op, String rule) {
        filterRule(b, "ip6tables -w", chain, op, rule);
    }

    /** REJECT 失败时不把整链判失败：先 try_reject，再补一条同匹配的 DROP。
     *  支持 REJECT 的内核上 DROP 永远走不到；不支持时它就是降级兜底。 */
    private static void filterRule(StringBuilder b, String cmd, String chain, String op, String rule) {
        String prefix = cmd + " -t filter " + op + " " + chain + " ";
        boolean reject = rule.contains("-j REJECT");
        b.append(reject ? "try_reject" : "run").append(' ').append(prefix).append(rule).append('\n');
        if (reject) {
            int at = rule.indexOf("-j REJECT");
            b.append("run ").append(prefix).append(rule.substring(0, at)).append("-j DROP\n");
        }
    }

    private static void hook(StringBuilder b, String command, String where, String chain) {
        b.append("run ").append(command).append(" -A ").append(where).append(" -j ").append(chain).append("\n");
    }

    private static void verify(StringBuilder b, boolean local, boolean forward, boolean needV6,
                               boolean proxyV6, boolean dnsProxy, boolean proxyUdp,
                               boolean route4, boolean route6, List<String> ifs, boolean localBlock,
                               boolean forwardBlock4, boolean localBlock6, boolean forwardBlock6) {
        if (local) {
            b.append("iptables -w -t nat -C OUTPUT -j ").append(CH_LOCAL).append(" || FAILED=1\n");
            b.append("iptables -w -t mangle -C OUTPUT -j ").append(CH_UDP).append(" || FAILED=1\n");
            if (proxyUdp) b.append("iptables -w -t mangle -C PREROUTING -j ").append(CH_LOOP).append(" || FAILED=1\n");
            if (localBlock) {
                b.append("iptables -w -t filter -C OUTPUT -j ").append(CH_LOCAL_BLOCK).append(" || FAILED=1\n");
                b.append("iptables -w -t filter -C ").append(CH_LOCAL_BLOCK)
                        .append(" -m mark --mark 1/0xffffffff -j RETURN || FAILED=1\n");
            }
        }
        if (forward) {
            b.append("iptables -w -t nat -C PREROUTING -j ").append(CH_PRE).append(" || FAILED=1\n");
            b.append("iptables -w -t mangle -C PREROUTING -j ").append(CH_FORWARD_UDP).append(" || FAILED=1\n");
        }
        if (forwardBlock4) {
            for (String i : ifs) {
                b.append("iptables -w -t filter -C FORWARD");
                if (!"*".equals(i)) b.append(" -i ").append(i);
                b.append(" -j ").append(CH_FWD_BLOCK).append(" || FAILED=1\n");
            }
        }
        if (localBlock6) {
            b.append("ip6tables -w -t filter -C OUTPUT -j ").append(CH6_LOCAL_BLOCK).append(" || FAILED=1\n");
        }
        if (forwardBlock6) {
            for (String i : ifs) {
                b.append("ip6tables -w -t filter -C FORWARD");
                if (!"*".equals(i)) b.append(" -i ").append(i);
                b.append(" -j ").append(CH6_FWD_BLOCK).append(" || FAILED=1\n");
            }
        }
        if (route4) {
            b.append("ip rule show | grep -q 'fwmark 0x1.*lookup 100' || FAILED=1\n");
            b.append("ip route show table 100 | grep -q 'local default dev lo' || FAILED=1\n");
        }
        if (needV6 && local) {
            b.append("ip6tables -t mangle -C OUTPUT -j ").append(CH6_LOCAL).append(" || FAILED=1\n");
            if (proxyV6 || dnsProxy) b.append("ip6tables -t mangle -C PREROUTING -j ").append(CH6_LOOP).append(" || FAILED=1\n");
        }
        if (needV6 && forward) {
            b.append("ip6tables -t mangle -C PREROUTING -j ").append(CH6_PRE).append(" || FAILED=1\n");
        }
        if (route6) {
            b.append("ip -6 rule show | grep -q 'fwmark 0x1.*lookup 100' || FAILED=1\n");
            b.append("ip -6 route show table 100 | grep -q 'local default dev lo' || FAILED=1\n");
        }
    }

    private static void reset(StringBuilder b) {
        for (String c : CHAINS) {
            String fam = c.startsWith("TP6") ? "ip6tables -w" : "iptables -w";
            for (String t : new String[]{"nat", "mangle"}) {
                for (String h : new String[]{"OUTPUT", "PREROUTING"}) {
                    b.append("while ").append(fam).append(" -t ").append(t).append(" -D ").append(h)
                            .append(" -j ").append(c).append(" 2>/dev/null; do :; done\n");
                }
                b.append(fam).append(" -t ").append(t).append(" -F ").append(c).append(" 2>/dev/null\n");
                b.append(fam).append(" -t ").append(t).append(" -X ").append(c).append(" 2>/dev/null\n");
            }
        }
        for (String r : new String[]{"ip rule", "ip -6 rule"}) {
            b.append("while ").append(r).append(" del fwmark ").append(FW_MARK)
                    .append(" lookup ").append(TABLE).append(" 2>/dev/null; do :; done\n");
            b.append("while ").append(r).append(" del fwmark ").append(FW_MARK)
                    .append(" 2>/dev/null; do :; done\n");
        }
        b.append("ip route flush table ").append(TABLE).append(" 2>/dev/null\n");
        b.append("ip -6 route flush table ").append(TABLE).append(" 2>/dev/null\n");
        for (String[] h : BLOCK_HOOKS) {
            /* hook 可能带 -i（热点网卡），不能只按 -j 链名删除；按 -S 的整行回放删除 */
            b.append("while ").append(h[0]).append(" -t filter -S ").append(h[1])
                    .append(" | grep -q -- '-j ").append(h[2]).append("'; do\n");
            b.append("  R=$(").append(h[0]).append(" -t filter -S ").append(h[1])
                    .append(" | grep -- '-j ").append(h[2]).append("' | head -n 1)\n");
            b.append("  ").append(h[0]).append(" -t filter -D ").append(h[1])
                    .append(" ${R#-A ").append(h[1]).append("}\n");
            b.append("done\n");
            b.append(h[0]).append(" -t filter -F ").append(h[2]).append(" 2>/dev/null\n");
            b.append(h[0]).append(" -t filter -X ").append(h[2]).append(" 2>/dev/null\n");
        }
    }

    public static String cleanupScript() {
        StringBuilder b = new StringBuilder();
        b.append("#!/system/bin/sh\nset +e\nCLEAN=1\n");
        reset(b);
        for (String c : CHAINS) {
            String fam = c.startsWith("TP6") ? "ip6tables -w" : "iptables -w";
            b.append(fam).append(" -t nat -S ").append(c).append(" 2>/dev/null | grep -q . && CLEAN=0\n");
            b.append(fam).append(" -t mangle -S ").append(c).append(" 2>/dev/null | grep -q . && CLEAN=0\n");
        }
        b.append("ip rule show | grep -q 'fwmark 0x1.*lookup 100' && CLEAN=0\n");
        b.append("ip -6 rule show | grep -q 'fwmark 0x1.*lookup 100' && CLEAN=0\n");
        for (String[] h : BLOCK_HOOKS) {
            b.append(h[0]).append(" -t filter -S ").append(h[2])
                    .append(" 2>/dev/null | grep -q . && CLEAN=0\n");
        }
        b.append("[ \"$CLEAN\" -eq 1 ] && echo ROOT_CLEANED || echo ROOT_CLEAN_FAILED\n");
        return b.toString();
    }

    public static volatile String lastWarn = "";
    /** 内核不支持 REJECT，filter 拒绝已降级为 DROP；UI 要按这个改文案。 */
    public static volatile boolean lastRejectDowngraded;
    /** 最近一次成功下发后，规则网卡与实际默认路由的对账结果 */
    public static volatile EnvCheck.V lastEnv;
    private static long appliedGeneration;

    public static synchronized boolean owns(long generation) {
        return generation != 0 && appliedGeneration == generation;
    }

    public static synchronized boolean cleanupIfOwner(Context c, long generation) {
        if (generation == 0 || appliedGeneration != generation) return true;
        return cleanup(c);
    }

    public static String apply(Context c, String script) {
        return apply(c, script, 0);
    }

    public static synchronized String apply(Context c, String script, long generation) {
        File f = new File(c.getFilesDir(), "root.sh");
        try {
            FileOutputStream fos = new FileOutputStream(f);
            fos.write(script.getBytes("UTF-8"));
            fos.flush();
            fos.close();
        } catch (Exception e) {
            return "写入脚本失败: " + e.getMessage();
        }
        String out = Bin.runAndRead(20000L, "su", "-c", "sh " + f.getAbsolutePath());
        if (out == null) out = "";
        if (out.contains("ROOT_APPLIED") && !out.contains("ROOT_RULE_FAILED")) {
            appliedGeneration = generation;
            lastEnv = EnvCheck.parse(out);
            lastRejectDowngraded = out.contains("TPX_REJECT=0");
            return null;
        }
        File clean = new File(c.getFilesDir(), "clean.sh");
        boolean cleaned = false;
        try {
            FileOutputStream fos = new FileOutputStream(clean);
            fos.write(cleanupScript().getBytes("UTF-8"));
            fos.flush();
            fos.close();
            String cout = Bin.runAndRead(20000L, "su", "-c", "sh " + clean.getAbsolutePath());
            cleaned = cout != null && cout.contains("ROOT_CLEANED") && !cout.contains("ROOT_CLEAN_FAILED");
        } catch (Exception ignored) {
        }
        lastEnv = null;
        lastRejectDowngraded = false;
        if (cleaned) appliedGeneration = 0;
        String msg = out.length() > 0 ? out : "root 执行失败或超时";
        return cleaned ? msg + "；已回滚为直连" : msg + "；规则清理失败，已保留下次重试标记";
    }

    public static synchronized boolean cleanup(Context c) {
        appliedGeneration = 0;
        File f = new File(c.getFilesDir(), "clean.sh");
        try {
            FileOutputStream fos = new FileOutputStream(f);
            fos.write(cleanupScript().getBytes("UTF-8"));
            fos.flush();
            fos.close();
            String out = Bin.runAndRead(20000L, "su", "-c", "sh " + f.getAbsolutePath());
            boolean ok = out != null && out.contains("ROOT_CLEANED") && !out.contains("ROOT_CLEAN_FAILED");
            if (ok) lastEnv = null;
            return ok;
        } catch (Exception e) {
            return false;
        }
    }

    public static Map<String, String> iptablesSnapshot() {
        Map<String, String> m = new HashMap<String, String>();
        m.put("local", Bin.runAndRead("su", "-c", "iptables -w -t nat -S " + CH_LOCAL));
        m.put("forward", Bin.runAndRead("su", "-c", "iptables -w -t nat -S " + CH_PRE));
        m.put("udp", Bin.runAndRead("su", "-c", "iptables -w -t mangle -S " + CH_UDP));
        m.put("filter", Bin.runAndRead("su", "-c", "iptables -w -t filter -S"));
        m.put("filter6", Bin.runAndRead("su", "-c", "ip6tables -w -t filter -S"));
        m.put("filter4_local", Bin.runAndRead("su", "-c", "iptables -w -t filter -S " + CH_LOCAL_BLOCK));
        m.put("filter4_forward", Bin.runAndRead("su", "-c", "iptables -w -t filter -S " + CH_FWD_BLOCK));
        m.put("filter6_local", Bin.runAndRead("su", "-c", "ip6tables -w -t filter -S " + CH6_LOCAL_BLOCK));
        m.put("filter6_forward", Bin.runAndRead("su", "-c", "ip6tables -w -t filter -S " + CH6_FWD_BLOCK));
        m.put("rule", Bin.runAndRead("su", "-c", "ip rule show"));
        return m;
    }
}
