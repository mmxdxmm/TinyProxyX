package com.lcs.tproxy.root;

/**
 * 规则装上了 ≠ 规则有用：转发链是按「当时的网卡名」写的，热点晚一步起来、
 * 或者 ROM 换了个网卡名（ap0 / swlan0 / softap0…），链挂在一个不存在的 -i 上，
 * 设备流量从旁边走过去，界面上却还写着「已接管」。
 *
 * 这里只做一件事：拿脚本回显的 TPX_UP / TPX_IFS 对一下账，对不上就明说。
 * 判定写在表里，新增组合只加一行，不写 if 阶梯。
 */
public final class EnvCheck {

    public static final String OK = "ok";
    /** 没有默认路由（飞行模式/只连了热点）——不算错，只是没得比 */
    public static final String ALONE = "alone";
    public static final String MISMATCH = "mismatch";

    public static final class V {
        public final String kind;
        public final String up;
        public final String ifs;
        public final String note;

        V(String kind, String up, String ifs, String note) {
            this.kind = kind;
            this.up = up;
            this.ifs = ifs;
            this.note = note;
        }

        public boolean mismatch() {
            return MISMATCH.equals(kind);
        }
    }

    private EnvCheck() {
    }

    /** 从 root 脚本的 stdout 里读回显；没有回显（老脚本/执行失败）时给 ALONE，不误报 */
    public static V parse(String out) {
        String up = field(out, "TPX_UP=");
        String ifs = field(out, "TPX_IFS=");
        if (up == null || ifs == null) return new V(ALONE, up == null ? "" : up, ifs == null ? "" : ifs, "");
        String u = up.trim();
        String list = ifs.trim();
        if (u.length() == 0) return new V(ALONE, u, list, "没有默认路由，热点网卡无从比较");
        if (list.length() == 0 || list.contains("*")) return new V(OK, u, list, "");
        for (String one : list.split(",")) {
            if (u.equals(one.trim())) return new V(OK, u, list, "");
        }
        return new V(MISMATCH, u, list,
                "热点网卡 " + u + " 不在规则的网卡里（规则挂 " + list + "），转发不会生效");
    }

    private static String field(String out, String key) {
        if (out == null) return null;
        int at = out.indexOf(key);
        if (at < 0) return null;
        int end = out.indexOf('\n', at);
        String v = end < 0 ? out.substring(at + key.length()) : out.substring(at + key.length(), end);
        return v.trim();
    }
}
