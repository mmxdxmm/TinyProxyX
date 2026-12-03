package com.lcs.tproxy.vpn;

import android.app.Notification;
import android.app.Service;
import android.content.Intent;
import android.os.Build;
import android.os.Handler;
import android.os.IBinder;
import android.os.Looper;

import com.lcs.tproxy.core.Control;
import com.lcs.tproxy.core.Engine;
import com.lcs.tproxy.core.Notify;
import com.lcs.tproxy.model.Profile;
import com.lcs.tproxy.model.Store;
import com.lcs.tproxy.root.EnvCheck;
import com.lcs.tproxy.root.Root;

import java.util.ArrayList;
import java.util.List;

/** Root mode: no tun, no VpnService. xray listens for tproxy, iptables does the steering. */
public class RootService extends Service {

    public static final String ACTION_START = "com.lcs.tproxy.START_ROOT";
    public static final String ACTION_STOP = "com.lcs.tproxy.STOP_ROOT";
    private long generation;
    private boolean expectedStop;
    private final Handler ifaceHandler = new Handler(Looper.getMainLooper());
    private Runnable ifaceWatch;
    private List<String> appliedIfs;
    private boolean reapplying;

    @Override
    public IBinder onBind(Intent intent) {
        return null;
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        String action = intent == null ? "" : intent.getAction();
        if (ACTION_STOP.equals(action)) {
            expectedStop = true;
            stopForeground(true);
            stopSelf();
            return START_NOT_STICKY;
        }
        generation = intent.getLongExtra(Control.EXTRA_GENERATION, 0);
        if (!Control.current(generation)) {
            stopSelf();
            return START_NOT_STICKY;
        }
        try {
            Notification n = Notify.build(this, "TinyProxy X", "热点模式正在连接", true);
            if (Build.VERSION.SDK_INT >= 34) {
                startForeground(Notify.ID, n, android.content.pm.ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE);
            } else {
                startForeground(Notify.ID, n);
            }
        } catch (Throwable e) {
            Control.failStart(generation, "热点前台服务启动失败：" + e.getClass().getSimpleName());
            Control.stop(this);
            stopSelf();
            return START_NOT_STICKY;
        }
        new Thread(new Runnable() {
            public void run() {
                boot(generation);
            }
        }, "root-boot").start();
        return START_NOT_STICKY;
    }

    private void boot(long id) {
        if (!Control.current(id)) return;
        Store.Settings s = Store.I.settings;
        String err = Engine.I.start(this, true, id);
        if (err != null) {
            fail(id, err);
            return;
        }
        if (!Control.current(id)) return;
        List<String> ifs = Root.effectiveIfs(s);
        StringBuilder note = new StringBuilder();
        for (int i = 0; i < ifs.size(); i++) note.append(i > 0 ? "," : "").append(ifs.get(i));
        Profile p = Store.I.selected();
        String v6 = p == null ? Profile.V6_PROXY : p.v6;
        String script = Root.script(this, s, ifs, Engine.I.redirectPort, Engine.I.tproxyPort,
                android.os.Process.myUid(), v6, p);
        String r = Root.apply(this, script, id);
        if (r != null) {
            fail(id, "iptables 失败: " + r);
            return;
        }
        if (!Control.current(id)) {
            cleanupCancelledBoot();
            return;
        }
        armed(true);
        appliedIfs = new ArrayList<String>(ifs);
        startIfaceWatch(id);
        EnvCheck.V env = Root.lastEnv;
        if (env != null && env.mismatch()) Engine.I.log("警告：" + env.note);
        if (s.rootHotspot && Root.hotspotIfaces().isEmpty()) {
            Engine.I.log("当前未检测到热点网卡，热点起来后会自动重下规则");
        }
        if (Root.lastRejectDowngraded) {
            Engine.I.log("警告：内核不支持 REJECT，禁用已降级为 DROP，部分 App 会等到超时");
        }
        Engine.I.log("root 规则已核验：网卡 " + note
                + " · UDP " + policyText(Root.udpPolicy(s, p))
                + " · QUIC443 " + policyText(Root.quicPolicy(s, p))
                + " · DNS " + policyText(Root.dnsPolicy(s, p))
                + " · IPv6 " + v6Text(v6));
        if (!Control.finishStart(id, p == null ? "" : p.name, true)) cleanupCancelledBoot();
    }

    /** 热点晚起/改名：规则按旧网卡名挂的 -i 会失效，定期比一次并重下。
     *  只在转发开启时跑；网卡列表没变就不动现有连接。 */
    private void startIfaceWatch(final long id) {
        stopIfaceWatch();
        ifaceWatch = new Runnable() {
            public void run() {
                if (!Control.current(id) || !Store.I.settings.rootHotspot) return;
                List<String> now = Root.effectiveIfs(Store.I.settings);
                if (!now.equals(appliedIfs) && !reapplying) {
                    reapplying = true;
                    appliedIfs = new ArrayList<String>(now);
                    Engine.I.log("热点网卡变化，正在重下规则：" + now);
                    new Thread(new Runnable() {
                        public void run() {
                            reapplyRoot(id);
                        }
                    }, "root-iface").start();
                }
                ifaceHandler.postDelayed(this, 6000);
            }
        };
        ifaceHandler.postDelayed(ifaceWatch, 6000);
    }

    private void reapplyRoot(long id) {
        if (!Control.current(id)) {
            reapplying = false;
            return;
        }
        Store.Settings s = Store.I.settings;
        List<String> ifs = Root.effectiveIfs(s);
        Profile p = Store.I.selected();
        String v6 = p == null ? Profile.V6_PROXY : p.v6;
        String script = Root.script(this, s, ifs, Engine.I.redirectPort, Engine.I.tproxyPort,
                android.os.Process.myUid(), v6, p);
        String err = Root.apply(this, script, id);
        reapplying = false;
        if (err != null) {
            Engine.I.log("热点网卡变化后重下规则失败：" + err);
            return;
        }
        Engine.I.log("热点网卡已更新：" + ifs);
    }

    private void stopIfaceWatch() {
        if (ifaceWatch != null) {
            ifaceHandler.removeCallbacks(ifaceWatch);
            ifaceWatch = null;
        }
    }

    private static String policyText(String p) {
        if (Profile.UDP_BLOCK.equals(p) || Profile.DNS_BLOCK.equals(p)) return "禁用";
        if (Profile.UDP_DIRECT.equals(p) || Profile.DNS_DIRECT.equals(p)) return "直连";
        return "代理";
    }

    private static String v6Text(String v6) {
        if (Profile.V6_BLOCK.equals(v6)) return "拒绝 TCP/UDP（ICMPv6 放行；内核不支持 REJECT 时降级为 DROP）";
        if (Profile.V6_DIRECT.equals(v6)) return "直连（会漏）";
        return "直送链路";
    }

    private void armed(boolean on) {
        Store.I.settings.rootArmed = on;
        Store.I.save();
    }

    private void fail(long id, String msg) {
        if (Control.failStart(id, msg)) {
            Engine.I.stopIfOwner(this, generation);
            boolean clean = Root.cleanup(this);
            armed(!clean);
            Control.message = msg + (clean ? "" : "；规则清理失败，已保留下次重试标记");
            Control.changed();
        }
        stopForeground(true);
        stopSelf();
    }

    private void cleanupCancelledBoot() {
        expectedStop = true;
        Engine.I.stopIfOwner(this, generation);
        if (Root.owns(generation)) armed(!Root.cleanupIfOwner(this, generation));
        stopForeground(true);
        stopSelf();
    }

    @Override
    public void onTaskRemoved(Intent rootIntent) {
        expectedStop = true;
        Engine.I.log("任务卡片被移除，停止热点模式并清理规则");
        Control.stop(this);
        stopForeground(true);
        stopSelf();
        super.onTaskRemoved(rootIntent);
    }

    @Override
    public void onDestroy() {
        stopIfaceWatch();
        reapplying = false;
        stopForeground(true);
        if (!expectedStop && !Control.busy() && !"idle".equals(Control.state) && Control.running()) Control.stop(this);
        super.onDestroy();
    }
}
