package com.lcs.tproxy.inject;

import java.util.HashMap;
import java.util.Map;

/** Legacy TinyProxy config (Socks5ProxyConfig in 3.2.7): the key=value; ini dialect.
 *  Keys are read by name into a small map — the old fixed slot array made deleting a key
 *  shift every following index, which is exactly how a parser silently starts reading
 *  http_port into the dns field. */
public class Ini {

    public String raw = "";
    public int listenPort = 65080;
    public String localIp = "127.0.0.1";

    public String httpIp = "";
    public int httpPort = 80;
    public String httpFirst = "";
    public String httpDel = "";

    public String httpsIp = "";
    public int httpsPort = 443;
    public String httpsFirst = "";
    public String httpsDel = "";

    public boolean httpOn = true;
    public boolean httpsOn = true;
    /** http_direct=on：明文 HTTP 直连目标，不经过网关（原版 Socks5ProxyConfig.isHttpDirect 写死 false） */
    public boolean httpDirect = false;
    /** https_direct=on：CONNECT 直连目标，不经过网关（原版写死 false） */
    public boolean httpsDirect = false;
    /** 界面语义：是否注入模板 = 非直连。真值由 parse 从 http_direct/https_direct 推出来 */
    public boolean httpDispose = true;
    public boolean httpsDispose = true;
    /** 旧字段，已经没有「明文塞进 https 网关」这种接管了，保留只为读老配置。
     *  2.0.4 起不再写盘，读到只留一句提示（{@link #compatNote}）。 */
    @Deprecated
    public boolean httpFallbackHttps = false;

    /** 读老配置时遇到的废弃键，交给调用方决定要不要写进日志 */
    public String compatNote = "";

    /** 一个槽到底怎么走。这张枚举就是「卡片上写的」和「InjectServer 真走的」之间唯一的那层。
     *  DIRECT：这一槽不参与，目标由内核直连（走真实网络）；
     *  INJECT：经网关 + 模板替换请求行；RAW：经网关、原样转发；
     *  VIA_HTTPS：http 槽没填网关，80 端口交给 https 槽发 CONNECT（只有 http 槽可能取这个值）。 */
    public enum SlotMode { INJECT, RAW, DIRECT, VIA_HTTPS }
    /** 模板被网关拒绝时是否自动改用普通 CONNECT；默认关：让配置错误暴露出来 */
    public boolean injectFallback = false;

    /** http | https | tcp | udp  (原版 dns_tcp) */
    public String dnsTcp = "http";
    public String dnsUrl = "";
    public String dnsIp = "";
    public int dnsPort = 53;
    public int dnsListenPort = 0;

    public String name = "";
    public String apn = "";
    public String v2rayDomain = "";
    public String confModel = "";

    /** parse; comment char # and ; terminator, values may be quoted */
    public static Ini parse(String text) {
        Ini c = new Ini();
        c.raw = text == null ? "" : text;
        /* 单趟扫描：不再 split("[\\r\\n]+")（每次都要编正则、还要建一个行数组），
         * 也不再为每行 substring 两次。行边界、# 注释、= 分隔用三个下标一起认。 */
        Map<String, String> kv = new HashMap<String, String>(16);
        int n = c.raw.length();
        int i = 0;
        while (i < n) {
            char ch = c.raw.charAt(i);
            if (ch == '\r' || ch == '\n') {
                i++;
                continue;
            }
            int end = i;
            int hash = -1;
            int eq = -1;
            while (end < n) {
                char d = c.raw.charAt(end);
                if (d == '\r' || d == '\n') break;
                if (d == '#') {
                    if (hash < 0) hash = end;
                } else if (d == '=' && eq < 0 && hash < 0) {
                    eq = end;
                }
                end++;
            }
            int stop = hash < 0 ? end : hash;
            if (eq > i) {
                int ks = i;
                int ke = eq;
                while (ks < ke && c.raw.charAt(ks) <= ' ') ks++;
                while (ke > ks && c.raw.charAt(ke - 1) <= ' ') ke--;
                if (ke > ks) {
                    int vs = eq + 1;
                    int ve = stop;
                    while (vs < ve && isTrim(c.raw.charAt(vs))) vs++;
                    while (ve > vs && isTrim(c.raw.charAt(ve - 1))) ve--;
                    kv.put(c.raw.substring(ks, ke), unescape(c.raw.substring(vs, ve)));
                }
            }
            i = end;
        }
        c.listenPort = num(v(kv, "listen_port"), 65080);
        c.localIp = str(v(kv, "local_ip"), "127.0.0.1");
        c.httpIp = str(v(kv, "http_ip"), "");
        c.httpPort = num(v(kv, "http_port"), 80);
        c.httpFirst = str(v(kv, "http_first"), "");
        c.httpDel = str(v(kv, "http_del"), str(v(kv, "http_delate"), ""));
        c.httpOn = on(v(kv, "http_others"), true);
        c.httpDirect = on(v(kv, "http_direct"), false);
        c.httpDispose = !c.httpDirect;
        c.httpsIp = str(v(kv, "https_ip"), "");
        c.httpsPort = num(v(kv, "https_port"), 443);
        c.httpsFirst = str(v(kv, "https_first"), "");
        c.httpsDel = str(v(kv, "https_del"), str(v(kv, "https_delate"), ""));
        c.httpsOn = on(v(kv, "https_connect"), true);
        c.httpsDirect = on(v(kv, "https_direct"), false);
        c.httpsDispose = !c.httpsDirect;
        /* 新键优先：http_mode / https_mode 是 2.0.4 起写盘的「意图」。
         * 值不认识就静默回落老键（拼错一个字母不该让整条配置炸掉）。
         * 落到老字段而不是另存一份 mode，是为了让执行链（InjectServer）和界面读到的
         * 永远是同一组字段 —— 一处算、别处读，才不会像 2.0.3 那样显示和行为各走一套。 */
        c.compatNote = applyMode(c, true, v(kv, "http_mode")) ? c.compatNote
                : badMode(c, "http_mode", v(kv, "http_mode"));
        c.compatNote = applyMode(c, false, v(kv, "https_mode")) ? c.compatNote
                : badMode(c, "https_mode", v(kv, "https_mode"));
        c.httpFallbackHttps = on(v(kv, "http_fallback"), false);
        if (v(kv, "http_fallback") != null) {
            c.compatNote = "http_fallback 已废弃（明文塞进 https 网关的接管早就不做了），按原值忽略";
        }
        c.injectFallback = on(v(kv, "inject_fallback"), false);
        c.dnsTcp = str(v(kv, "dns_tcp"), "http");
        c.dnsUrl = str(v(kv, "dns_url"), "");
        c.dnsIp = str(v(kv, "dns_ip"), "");
        c.dnsPort = num(v(kv, "dns_port"), 53);
        c.dnsListenPort = num(v(kv, "dns_listen_port"), 0);
        c.name = str(v(kv, "name"), str(v(kv, "remarks"), ""));
        c.apn = str(v(kv, "apn"), "");
        c.v2rayDomain = str(v(kv, "v2ray_domain"), "");
        c.confModel = str(v(kv, "conf_model"), "");
        return c;
    }

    private static String v(Map<String, String> kv, String key) {
        return kv.get(key);
    }

    /** 值两侧要去掉的字符。用 switch 让 javac 生成跳转表：一次间接跳转，没有 7 次比较。 */
    private static boolean isTrim(char c) {
        switch (c) {
            case ' ':
            case '\t':
            case '"':
            case '\'':
            case ';':
            case '\r':
            case '\n':
                return true;
            default:
                return false;
        }
    }

    public static String unescape(String s) {
        StringBuilder b = new StringBuilder(s.length());
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c != '\\' || i + 1 >= s.length()) {
                b.append(c);
                continue;
            }
            char n = s.charAt(++i);
            switch (n) {
                case 'r': b.append('\r'); break;
                case 'n': b.append('\n'); break;
                case 't': b.append('\t'); break;
                default: b.append(n);
            }
        }
        return b.toString();
    }

    public static String escape(String s) {
        StringBuilder b = new StringBuilder();
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '\r': b.append("\\r"); break;
                case '\n': b.append("\\n"); break;
                case '\t': b.append("\\t"); break;
                default: b.append(c);
            }
        }
        return b.toString();
    }

    private static String str(String v, String def) {
        return v == null || v.length() == 0 ? def : v;
    }

    private static int num(String v, int def) {
        try {
            return v == null ? def : Integer.parseInt(v.trim());
        } catch (Exception e) {
            return def;
        }
    }

    private static boolean on(String v, boolean def) {
        if (v == null || v.length() == 0) return def;
        String s = v.trim().toLowerCase();
        return s.equals("on") || s.equals("true") || s.equals("1") || s.equals("yes");
    }

    /* --------------------------------------------------------- 新键 → 老字段 */

    /** 把 http_mode/https_mode 落回老字段，返回 false 表示值不认识（调用方记一句回落提示）。
     *  新键只是「意图」，执行链只认老字段；两者落成同一组字段，才不会出现显示一套、跑一套。 */
    private static boolean applyMode(Ini c, boolean http, String raw) {
        if (raw == null || raw.length() == 0) return true;
        String m = raw.trim().toLowerCase().replace('_', '-');
        if (http) {
            if (m.equals("inject")) { c.httpOn = true; c.httpDirect = false; return true; }
            if (m.equals("raw")) { c.httpOn = true; c.httpDirect = false; c.httpFirst = ""; return true; }
            if (m.equals("direct")) { c.httpOn = false; return true; }
            if (m.equals("via-https") || m.equals("viahttps")) {
                c.httpOn = true; c.httpDirect = false; c.httpIp = "";
                return true;
            }
            return false;
        }
        if (m.equals("inject")) { c.httpsOn = true; c.httpsDirect = false; return true; }
        if (m.equals("raw")) { c.httpsOn = true; c.httpsDirect = false; c.httpsFirst = ""; return true; }
        if (m.equals("direct")) { c.httpsOn = false; return true; }
        return false;
    }

    private static String badMode(Ini c, String key, String raw) {
        String note = key + " 取值「" + (raw == null ? "" : raw.trim()) + "」不认识，已按老键推导";
        return c.compatNote.length() == 0 ? note : c.compatNote + "；" + note;
    }

    /** 枚举 → 写盘用的字符串 */
    public static String modeKey(SlotMode m) {
        switch (m) {
            case INJECT: return "inject";
            case RAW: return "raw";
            case DIRECT: return "direct";
            default: return "via-https";
        }
    }

    public String dump() {
        StringBuilder b = new StringBuilder();
        b.append("listen_port=").append(listenPort).append(";\n");
        b.append("local_ip=").append(localIp).append(";\n\n");
        /* 新键写在各自键组第一行；老键按字段原样写。
         * 不能再按投影写老键：http_ip 空 + https 暂无网关时投影是 DIRECT，
         * 写成 http_others=off 就把「借槽等网关」的意图永久抹掉了，之后补上
         * https_ip 也不会再接管。direct 的两种老写法也因此各自保留。 */
        SlotMode hm = httpDeclaredMode();
        SlotMode sm = httpsMode();
        b.append("http_mode=").append(modeKey(hm)).append(";\n");
        b.append("http_others=").append(httpOn ? "on" : "off").append(";\n");
        b.append("http_direct=").append(httpDirect ? "on" : "off").append(";\n");
        b.append("http_ip=").append(httpIp).append(";\n");
        b.append("http_port=").append(httpPort).append(";\n");
        b.append("http_del=\"").append(httpDel).append("\";\n");
        b.append("http_first=\"").append(escape(httpFirst)).append("\";\n\n");
        /* https 没有「借槽」态：direct 的三种成因（关、direct=on、ip 空）
         * 用 https_mode=direct 写都会把 https_connect 改回 off，所以 direct 不落新键，
         * 让老键原样保留。inject/raw 的字段与新键一一对应，照写。 */
        if (sm == SlotMode.INJECT || sm == SlotMode.RAW) {
            b.append("https_mode=").append(modeKey(sm)).append(";\n");
        }
        b.append("https_connect=").append(httpsOn ? "on" : "off").append(";\n");
        b.append("https_direct=").append(httpsDirect ? "on" : "off").append(";\n");
        b.append("https_ip=").append(httpsIp).append(";\n");
        b.append("https_port=").append(httpsPort).append(";\n");
        b.append("https_del=\"").append(httpsDel).append("\";\n");
        b.append("https_first=\"").append(escape(httpsFirst)).append("\";\n\n");
        b.append("inject_fallback=").append(injectFallback ? "on" : "off").append(";\n");
        b.append("dns_tcp=").append(dnsTcp).append(";\n");
        if (dnsUrl.length() > 0) b.append("dns_url=\"").append(dnsUrl).append("\";\n");
        if (dnsIp.length() > 0) b.append("dns_ip=").append(dnsIp).append(";\n");
        if (dnsPort > 0 && dnsPort != 53) b.append("dns_port=").append(dnsPort).append(";\n");
        if (dnsListenPort > 0) b.append("dns_listen_port=").append(dnsListenPort).append(";\n");
        if (name.length() > 0) b.append("remarks=").append(name).append(";\n");
        return b.toString();
    }

    public String summary() {
        return "HTTP " + httpLabel() + "  ·  HTTPS " + httpsLabel();
    }

    /* ------------------------------------------------------------ 卡片上的去向 */

    /* 下面这几个方法是「配置卡」上那两行的唯一真源，取值与 InjectServer 的分派表逐格
     * 一致（InjectServer 的 USE / GW / PATH 三张表）。
     * 为什么不让 UI 自己推：2.0.3 之前 injectSummary 另写了一套 if，于是
     *   · http_ip 空（实际交给 https 槽发 CONNECT）被显示成「跟随目标:80」；
     *   · http_others=off（实际 80 端口直连目标）被显示成「· 关闭」；
     *   · 只要 http_first 非空就写「· 注入」，可 http_ip 空时那个模板根本用不上。
     * 显示和行为各写一套，必然漂移 —— 现在只有一处算。 */

    /** 配置里声明的槽行为，不看 https 槽有没有网关。dump 必须用它：
     *  「借槽等网关」是一种配置意图，不能因为当下没网关就写成 direct。 */
    public SlotMode httpDeclaredMode() {
        if (!httpOn || httpDirect) return SlotMode.DIRECT;
        if (httpIp.length() == 0) return SlotMode.VIA_HTTPS;
        return httpFirst.length() == 0 ? SlotMode.RAW : SlotMode.INJECT;
    }

    /** 80 端口实际往哪走。只有这一槽可能 VIA_HTTPS。 */
    public SlotMode httpMode() {
        SlotMode declared = httpDeclaredMode();
        if (declared != SlotMode.VIA_HTTPS) return declared;
        /* 交给 https 槽 ≠ 一定走网关：InjectServer 的 GW[1] 还要求
         * https_connect=on、https_direct=off、https_ip 非空，缺一样 PATH 仍是 0（直连）。
         * 标签必须按这个结果说，否则又回到「显示接管、实际直连」。 */
        return httpsMode() == SlotMode.DIRECT ? SlotMode.DIRECT : SlotMode.VIA_HTTPS;
    }

    /** 443 及其它端口实际往哪走。https 槽没有「借槽」出口，空 ip 就是直连。 */
    public SlotMode httpsMode() {
        if (!httpsOn || httpsDirect || httpsIp.length() == 0) return SlotMode.DIRECT;
        return httpsFirst.length() == 0 ? SlotMode.RAW : SlotMode.INJECT;
    }

    public String httpLabel() {
        switch (httpMode()) {
            case INJECT:
                return httpIp + ":" + httpPort + " · 注入 http_first";
            case RAW:
                return httpIp + ":" + httpPort + " · 原样转发（模板为空）";
            case VIA_HTTPS:
                return "由 https 接管 → " + httpsIp + ":" + httpsPort + " · "
                        + (httpsFirst.length() > 0 ? "https_first" : "裸 CONNECT");
            default:
                return "直连目标 · " + httpDirectReason() + "（走真实网络）";
        }
    }

    private String httpDirectReason() {
        if (!httpOn) return "http_others=off";
        if (httpDirect) return "http_direct=on";
        return "http_ip 未填且 https 槽无网关";
    }

    public String httpsLabel() {
        switch (httpsMode()) {
            case INJECT:
                return httpsIp + ":" + httpsPort + " · 注入 https_first";
            case RAW:
                return httpsIp + ":" + httpsPort + " · 原样转发（模板为空）";
            default:
                return "直连目标 · " + (!httpsOn ? "https_connect=off"
                        : httpsDirect ? "https_direct=on" : "https_ip 未填") + "（走真实网络）";
        }
    }

    /** 模式行说的是「80 端口和 443 端口什么关系」，不再读那个已经没人用的 http_fallback */
    public String modeLabel() {
        if (httpMode() == SlotMode.VIA_HTTPS) return "80 端口由 https 槽接管";
        /* 配置上交给了 https、但那一槽没有可用网关：实际直连，别把「配置关系」
         * 说成「正在接管」，也别抹成互不相干。 */
        if (httpOn && !httpDirect && httpIp.length() == 0) {
            return "80 端口交给 https 槽（当前无网关，实际直连）";
        }
        return "http / https 各自独立";
    }

    public boolean hasTemplate() {
        return httpFirst.length() > 0 || httpsFirst.length() > 0;
    }

    /** Neutral example: no carrier bait domain, exactly the shapes the original shipped.
     *  The https default is verbatim from the 3.2.7 dex ("CONNECT [H] HTTP/1.1\r\nHost: [H]\r\n\r\n").
     *  In it [H] expands to host:port (ProxyTask.doConnect builds host0 + ":" + port0), and in the
     *  http template [U] is the raw request target, which is what SocketThreadOutput.httpmod uses. */
    public static Ini defaults() {
        Ini c = new Ini();
        c.httpFirst = "[M] [U] [V]\r\n";
        c.httpsFirst = "CONNECT [H] HTTP/1.1\r\nHost: [H]\r\n\r\n";
        c.httpDel = "Host,X-Online-Host";
        c.httpsDel = "Host,X-Online-Host";
        return c;
    }
}
