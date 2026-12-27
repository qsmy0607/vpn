package net.gptxr.lantu;

import android.app.Activity;
import android.content.*;
import android.graphics.*;
import android.graphics.drawable.GradientDrawable;
import android.net.VpnService;
import android.os.*;
import android.security.keystore.*;
import android.util.Base64;
import android.view.*;
import android.widget.*;
import com.wireguard.android.backend.*;
import com.wireguard.config.Config;
import com.wireguard.crypto.Key;
import com.wireguard.crypto.KeyPair;
import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.util.*;
import java.util.concurrent.*;
import javax.crypto.*;
import javax.crypto.spec.GCMParameterSpec;
import org.json.*;

public class Main extends Activity {
    static final int BLUE=0xff414fc9, INK=0xff222e51, MUTED=0xff596686;
    static final ExecutorService worker=Executors.newSingleThreadExecutor();
    static final Handler ui=new Handler(Looper.getMainLooper());
    static volatile Main screen;
    static GoBackend backend;
    static String token="", account="", active="", selected="";
    static KeyPair keys;
    static volatile boolean busy, connected;
    static final Map<String,String> nodes=new LinkedHashMap<>();
    static final Tunnel tunnel=new Tunnel(){
        public String getName(){return "Lantu";}
        public void onStateChange(State s){
            if(s==State.DOWN) ui.post(()->{
                if(connected){connected=false;active="";render("连接已断开");}
            });
        }
    };
    LinearLayout box;
    TextView notice;
    EditText username,password,confirm;
    boolean registering;
    int dp(int n){return Math.round(n*getResources().getDisplayMetrics().density);}
    GradientDrawable shape(int color,int radius){
        GradientDrawable d=new GradientDrawable();d.setColor(color);d.setCornerRadius(dp(radius));return d;
    }
    <T extends View> T add(T v,int h,int gap){
        LinearLayout.LayoutParams p=new LinearLayout.LayoutParams(-1,h<0?-2:dp(h));p.topMargin=dp(gap);
        box.addView(v,p);return v;
    }
    TextView label(String text,int size,int color,int gap){
        TextView t=new TextView(this);t.setText(text);t.setTextColor(color);t.setTextSize(size);t.setGravity(Gravity.CENTER);
        return add(t,-1,gap);
    }
    void button(String text,boolean primary,Runnable action){
        Button b=new Button(this);b.setAllCaps(false);b.setText(text);b.setTextSize(16);
        b.setTextColor(primary?Color.WHITE:BLUE);b.setBackground(shape(primary?BLUE:0xffedf0ff,26));
        b.setEnabled(!busy);b.setOnClickListener(v->{if(!busy)action.run();});add(b,52,14);
    }
    EditText field(String hint,boolean secret){
        EditText e=new EditText(this);e.setHint(hint);e.setTextColor(INK);e.setHintTextColor(MUTED);
        e.setBackground(shape(Color.WHITE,14));e.setPadding(dp(18),0,dp(12),0);e.setSingleLine();
        e.setInputType(secret?129:0x80001);e.setSaveEnabled(false);return add(e,54,12);
    }
    public void onCreate(Bundle b){
        super.onCreate(b);screen=this;
        if(backend==null)backend=new GoBackend(getApplicationContext());
        ScrollView root=new ScrollView(this);root.setBackgroundColor(0xfff7f8ff);root.setFillViewport(true);
        root.setOnApplyWindowInsetsListener((v,i)->{
            android.graphics.Insets p=i.getInsets(WindowInsets.Type.systemBars()|WindowInsets.Type.ime()|WindowInsets.Type.displayCutout());
            v.setPadding(p.left,p.top,p.right,p.bottom);return i;
        });
        box=new LinearLayout(this);box.setOrientation(LinearLayout.VERTICAL);box.setGravity(Gravity.CENTER);
        box.setPadding(dp(26),dp(30),dp(26),dp(30));root.addView(box);setContentView(root);draw("");
    }
    protected void onDestroy(){if(screen==this)screen=null;super.onDestroy();}
    static void render(String message){if(screen!=null)screen.draw(message);}
    void draw(String message){
        box.removeAllViews();
        ImageView logo=new ImageView(this);logo.setImageResource(R.drawable.icon);add(logo,58,0);
        label("岚途 VPN",31,BLUE,12).setTypeface(Typeface.DEFAULT_BOLD);
        boolean auth=token.isEmpty();
        label(auth?(registering?"创建账号 · 启用后即可登录":"一键连接，安心上网"):account,15,MUTED,6);
        notice=label(busy?"正在处理，请稍候…":message,14,INK,16);
        if(auth){
            username=field(registering?"账号 · 4–32 位字母、数字或下划线":"账号",false);
            username.setText(account);password=field(registering?"密码 · 10–128 位":"密码",true);
            if(registering)confirm=field("再次输入密码",true);
            button(registering?"注册账号":"登录",true,this::authenticate);
            button(registering?"返回登录":"立即注册",false,()->{registering=!registering;draw("");});
        }else{
            label(connected?"已连接":"已断开",25,connected?0xff137453:INK,14);
            label(nodes.getOrDefault(selected,"暂无在线线路"),17,INK,8);
            button(connected?"断开连接":"连接",true,()->{
                if(connected){run("正在断开",()->{down();event("disconnect");return "";});return;}
                if(!nodes.containsKey(selected)){notice.setText("请先刷新线路");return;}
                Intent consent=VpnService.prepare(this);
                if(consent!=null)startActivityForResult(consent,5);else connect();
            });
            if(!connected){
                for(String id:nodes.keySet())button((id.equals(selected)?"✓  ":"")+nodes.get(id),false,()->{selected=id;draw("");});
                button("刷新线路",false,()->run("正在更新线路",()->{refresh();return "";}));
                button("退出账号",false,()->run("正在退出",()->{
                    try{api("auth/logout",new JSONObject());}catch(Exception ignored){}
                    clear();return ""; }));
            }else label("切换线路前请先断开",13,MUTED,16);
        }
        label("ANDROID    ·    1.0.0 BETA",11,MUTED,28);
    }
    static class Failure extends Exception {Failure(String s){super(s);}}
    void run(String text,Callable<String> task){
        if(busy)return;busy=true;notice.setText(text);
        worker.execute(()->{
            String message;
            try{message=task.call();}
            catch(Failure e){message=e.getMessage();}
            catch(Exception e){message="操作失败，请检查网络或刷新线路后重试。";}
            final String result=message;
            ui.post(()->{busy=false;render(result);});
        });
    }
    static void clear(){token="";keys=null;nodes.clear();active=selected="";}
    static JSONObject api(String route,JSONObject body)throws Exception{
        HttpURLConnection c=(HttpURLConnection)new URL("https://vpn.gptxr.net/api/client/"+route).openConnection();
        c.setConnectTimeout(9000);c.setReadTimeout(12000);c.setInstanceFollowRedirects(false);
        if(!token.isEmpty())c.setRequestProperty("Authorization","Bearer "+token);
        try{
            if(body!=null){
                c.setDoOutput(true);c.setRequestProperty("Content-Type","application/json");
                try(OutputStream out=c.getOutputStream()){out.write(body.toString().getBytes(StandardCharsets.UTF_8));}
            }
            int status=c.getResponseCode();
            if(status==401||status==403){
                if(!token.isEmpty()){down();clear();throw new Failure("授权已失效，请重新登录");}
                throw new Failure(status==401?"账号或密码错误":"账号待启用或已停用，请联系管理员");
            }
            if(status==409)throw new Failure(route.equals("auth/register")?"该账号已被使用":"设备凭证不可用，请联系管理员");
            if(status==429)throw new Failure("请求过于频繁，请稍后重试");
            if(status<200||status>=300)throw new Failure("服务暂不可用，请稍后重试（"+status+"）");
            StringBuilder s=new StringBuilder();
            try(BufferedReader r=new BufferedReader(new InputStreamReader(c.getInputStream(),StandardCharsets.UTF_8))){
                String line;while((line=r.readLine())!=null)s.append(line);
            }
            return new JSONObject(s.toString());
        }finally{c.disconnect();}
    }
    KeyPair deviceKeys(String name)throws Exception{
        SharedPreferences prefs=getSharedPreferences("devices",MODE_PRIVATE);
        KeyStore store=KeyStore.getInstance("AndroidKeyStore");store.load(null);
        String alias="lantu-v1";
        if(!store.containsAlias(alias)){
            KeyGenerator g=KeyGenerator.getInstance("AES","AndroidKeyStore");
            g.init(new KeyGenParameterSpec.Builder(alias,KeyProperties.PURPOSE_ENCRYPT|KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes("GCM").setEncryptionPaddings("NoPadding").build());g.generateKey();
        }
        java.security.Key wrap=store.getKey(alias,null);
        Cipher cipher=Cipher.getInstance("AES/GCM/NoPadding");
        String record=prefs.getString(name,null);
        if(record!=null){
            String[] parts=record.split(":");
            cipher.init(Cipher.DECRYPT_MODE,wrap,new GCMParameterSpec(128,Base64.decode(parts[0],0)));
            cipher.updateAAD(name.getBytes(StandardCharsets.UTF_8));
            return new KeyPair(Key.fromBytes(cipher.doFinal(Base64.decode(parts[1],0))));
        }
        KeyPair fresh=new KeyPair();cipher.init(Cipher.ENCRYPT_MODE,wrap);
        cipher.updateAAD(name.getBytes(StandardCharsets.UTF_8));
        String data=Base64.encodeToString(cipher.getIV(),2)+":"+Base64.encodeToString(cipher.doFinal(fresh.getPrivateKey().getBytes()),2);
        if(!prefs.edit().putString(name,data).commit())throw new IOException();
        return fresh;
    }
    void authenticate(){
        String name=username.getText().toString().trim(),pass=password.getText().toString();
        boolean signup=registering;
        if(name.isEmpty()||pass.isEmpty()){notice.setText("请输入账号和密码");return;}
        if(signup&&(!name.matches("[A-Za-z0-9_]{4,32}")||pass.trim().length()<10||pass.length()>128)){
            notice.setText("请检查账号格式和密码长度");return;}
        if(signup&&!pass.equals(confirm.getText().toString())){notice.setText("两次输入的密码不一致");return;}
        account=name;
        run(signup?"正在注册":"正在登录",()->{
            JSONObject data=new JSONObject().put("username",name).put("password",pass);
            if(signup){
                api("auth/register",data);ui.post(()->{if(screen!=null)screen.registering=false;});
                return "注册成功，管理员启用后即可登录";
            }
            keys=deviceKeys(name);
            String pub=keys.getPublicKey().toBase64();
            data.put("deviceName",Build.MODEL).put("platform","Android").put("deviceFingerprint","android-"+pub).put("wgPublicKey",pub);
            token=api("auth/login",data).getString("token");refresh();return "";
        });
    }
    static void refresh()throws Exception{
        JSONArray list=api("nodes",null).getJSONArray("nodes");
        nodes.clear();
        for(int i=0;i<list.length();i++){
            JSONObject n=list.getJSONObject(i);
            if(!n.optBoolean("isMaintenance")&&"online".equals(n.optString("onlineStatus"))&&!n.getString("host").endsWith(".example.com"))
                nodes.put(n.getString("id"),n.getString("name"));
        }
        if(!nodes.containsKey(selected))selected=nodes.isEmpty()?"":nodes.keySet().iterator().next();
    }
    protected void onActivityResult(int request,int result,Intent data){
        super.onActivityResult(request,result,data);
        if(request==5){if(result==RESULT_OK)connect();else notice.setText("已取消 VPN 授权");}
    }
    static void down()throws Exception{
        backend.setState(tunnel,Tunnel.State.DOWN,null);connected=false;
    }
    static void event(String action)throws Exception{
        api("events",new JSONObject().put("action",action).put("nodeId",active));
    }
    void connect(){
        final String id=selected;
        run("正在建立安全连接…",()->{
            JSONObject cfg=api("config",new JSONObject().put("nodeId",id).put("action","connect")).getJSONObject("config");
            if(!keys.getPublicKey().toBase64().equals(cfg.getString("clientPublicKey")))throw new Failure("设备凭证不匹配，请重新登录");
            String address=cfg.getString("assignedIpv4");
            if(cfg.getBoolean("ipv6Supported")&&!cfg.isNull("assignedIpv6"))address+=", "+cfg.getString("assignedIpv6");
            String text="[Interface]\nPrivateKey = "+keys.getPrivateKey().toBase64()+"\nAddress = "+address+
                "\nDNS = "+cfg.getString("dnsServers")+"\n[Peer]\nPublicKey = "+cfg.getString("serverPublicKey")+
                "\nEndpoint = "+cfg.getString("endpoint")+"\nAllowedIPs = "+cfg.getString("allowedIps")+"\nPersistentKeepalive = 25\n";
            Config config=Config.parse(new BufferedReader(new StringReader(text)));
            try{
                backend.setState(tunnel,Tunnel.State.UP,config);
                Key server=Key.fromBase64(cfg.getString("serverPublicKey"));
                for(int i=0;i<30;i++){
                    Thread.sleep(700);
                    Statistics.PeerStats peer=backend.getStatistics(tunnel).peer(server);
                    if(peer!=null&&peer.latestHandshakeEpochMillis()>0){
                        active=id;connected=true;ui.postDelayed(Main::pulse,20000);return "";
                    }
                }
                throw new Failure("线路握手超时，请更换线路");
            }finally{if(!connected)down();}
        });
    }
    static void pulse(){
        if(!connected)return;
        worker.execute(()->{
            if(!connected)return;
            try{event("heartbeat");}
            catch(Exception e){if(!connected)ui.post(()->render("登录已失效，请重新登录"));}
            if(connected)ui.postDelayed(Main::pulse,20000);
        });
    }
}
