package org.cybershield.phase24;
import android.app.*;
import android.os.*;
import android.graphics.*;
import android.graphics.drawable.GradientDrawable;
import android.content.*;
import android.content.pm.*;
import android.database.*;
import android.database.sqlite.*;
import android.net.*;
import android.hardware.usb.*;
import android.view.*;
import android.widget.*;
import android.security.keystore.*;
import java.util.*;
import java.io.*;
import java.security.*;
import javax.crypto.*;
import javax.crypto.spec.GCMParameterSpec;
import org.json.*;
import java.nio.charset.StandardCharsets;
public class Main extends Activity {
 JSONObject s,model;SQLiteDatabase db;SharedPreferences prefs;int lang,page,bg,card,fg,muted,accent;boolean light,busy,inc;
 String[] keys={"home","scan","events","system","settings"};
 LinearLayout body;NotificationManager nm;
 byte[] read(InputStream raw,int limit)throws Exception{
  try(InputStream in=raw;ByteArrayOutputStream o=new ByteArrayOutputStream()){byte[] b=new byte[32768];int n;while((n=in.read(b))!=-1){if(o.size()+n>limit)throw new IOException();o.write(b,0,n);}return o.toByteArray();}
 }
 JSONObject asset(String n)throws Exception{return new JSONObject(new String(read(getAssets().open(n),3000000),StandardCharsets.UTF_8));}
 String t(String k){return s.optJSONArray(k)==null?k:s.optJSONArray(k).optString(lang);}
 int dp(int n){return Math.round(n*getResources().getDisplayMetrics().density);}
 public void onCreate(Bundle b){
  super.onCreate(b);
  try{s=asset("shared.json");model=asset("domain.json");}catch(Exception e){throw new IllegalStateException(e);}
  prefs=getSharedPreferences("prefs",0);lang=prefs.getInt("lang",0);light=prefs.getBoolean("light",false);
  db=openOrCreateDatabase("local.db",0,null);db.execSQL("CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY,utc DEFAULT CURRENT_TIMESTAMP,state,sha,kind)");
  nm=getSystemService(NotificationManager.class);
  if(b!=null)page=b.getInt("page"); else if(Intent.ACTION_SEND.equals(getIntent().getAction())){String shared=getIntent().getStringExtra(Intent.EXTRA_TEXT);if(shared!=null && shared.length()<=8192){try{checkUrl(shared.trim());page=2;}catch(Exception invalid){toast("error");}}}
  draw();
 }
 protected void onSaveInstanceState(Bundle b){super.onSaveInstanceState(b);b.putInt("page",page);}
 GradientDrawable fill(int c){GradientDrawable d=new GradientDrawable();d.setColor(c);d.setCornerRadius(dp(15));return d;}
 TextView text(LinearLayout l,String v,int size,int color){
  TextView x=new TextView(this);x.setText(v);x.setTextSize(size);x.setTextColor(color);x.setPadding(dp(12),dp(12),dp(12),dp(12));l.addView(x,new LinearLayout.LayoutParams(-1,-2));return x;
 }
 void label(String v){TextView x=text(body,v,16,fg);x.setBackground(fill(card));x.setTextIsSelectable(true);}
 void btn(String k,Runnable action,boolean primary){
  Button x=new Button(this);x.setAllCaps(false);x.setText(t(k));x.setTextColor(primary?bg:fg);x.setBackground(fill(primary?accent:card));x.setMinHeight(dp(52));x.setOnClickListener(v->{try{action.run();}catch(Exception e){toast("error");}});
  LinearLayout.LayoutParams lp=new LinearLayout.LayoutParams(-1,-2);lp.setMargins(0,dp(9),0,0);body.addView(x,lp);
 }
 void toast(String k){Toast.makeText(this,t(k),Toast.LENGTH_LONG).show();}
 void draw(){
  if(isDestroyed())return;
  JSONArray c=s.optJSONArray(light?"light":"dark");bg=Color.parseColor(c.optString(0));card=Color.parseColor(c.optString(1));fg=Color.parseColor(c.optString(2));muted=Color.parseColor(c.optString(3));accent=Color.parseColor(c.optString(4));
  LinearLayout root=new LinearLayout(this);root.setOrientation(1);root.setBackgroundColor(bg);root.setLayoutDirection(lang==2?1:0);
  root.setOnApplyWindowInsetsListener((v,i)->{v.setPadding(i.getSystemWindowInsetLeft(),i.getSystemWindowInsetTop(),i.getSystemWindowInsetRight(),i.getSystemWindowInsetBottom());return i;});
  TextView head=text(root,"  CyberShield    /    4.0.24",20,fg);head.setCompoundDrawablesRelativeWithIntrinsicBounds(getApplicationInfo().icon,0,0,0);
  ScrollView sc=new ScrollView(this);root.addView(sc,new LinearLayout.LayoutParams(-1,0,1));body=new LinearLayout(this);body.setOrientation(1);body.setPadding(dp(16),0,dp(16),dp(20));sc.addView(body);
  text(body,t(keys[page]),26,fg).setTypeface(Typeface.DEFAULT_BOLD);
  LinearLayout nav=new LinearLayout(this);nav.setBackgroundColor(card);root.addView(nav);
  for(int j=0;j<5;j++){final int ix=j;Button x=new Button(this);x.setAllCaps(false);x.setText(t(keys[j]));x.setPadding(2,2,2,2);x.setTextSize(12);x.setTextColor(j==page?accent:muted);x.setBackgroundColor(card);x.setOnClickListener(v->{page=ix;draw();});nav.addView(x,new LinearLayout.LayoutParams(0,dp(62),1));}
  if(busy)label(t("busy"));
  if(page==0){
   label(t("checks")+"   "+DatabaseUtils.longForQuery(db,"SELECT count(*) FROM events",null)+"      /      "+t("inc")+"   "+DatabaseUtils.longForQuery(db,"SELECT count(*) FROM events WHERE state='warn'",null));
   btn("scan",()->{page=1;draw();},true);text(body,t("recent"),17,muted);
  }
  if(page==1&&!busy){
   label(t("max").replace("64","16"));btn("file",()->pick(1),true);
   EditText f=new EditText(this);f.setHint("https://");f.setSingleLine(true);f.setTextColor(fg);f.setHintTextColor(muted);f.setInputType(17);body.addView(f);
   btn("link",()->{try{checkUrl(f.getText().toString().trim());}catch(Exception e){toast("error");}},false);
   text(body,t("copy"),14,muted);if(!new File(getFilesDir(),"safe").exists())btn("backup",()->pick(2),false);
   if(new File(getFilesDir(),"safe").exists())btn("restore",()->create(3,"CyberShield-restore-"+System.currentTimeMillis()+".bin"),false);
  }
  if(page<=2){
   if(page==2){btn(inc?"all":"inc",()->{inc=!inc;draw();},false);btn("report",()->create(4,"CyberShield.json"),false);}
   try(Cursor q=db.rawQuery("SELECT utc,state,kind,sha FROM events "+(page==2&&inc?"WHERE state='warn' ":"")+"ORDER BY id DESC LIMIT "+(page==2?100:3),null)){
    if(q.getCount()==0)text(body,t("empty"),15,muted);
    while(q.moveToNext()){text(body,q.getString(0)+" UTC   ·   "+t(q.getString(2)),13,muted);label(t(q.getString(1))+"\n"+q.getString(3));}
   }
  }
  if(page==3){
   text(body,t("note"),14,muted);
   ConnectivityManager cm=getSystemService(ConnectivityManager.class);NetworkCapabilities n=cm.getNetworkCapabilities(cm.getActiveNetwork());
   label(t("net")+"   "+(n==null?t("off"):n.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)?"Wi-Fi":n.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)?"WAN":n.hasTransport(NetworkCapabilities.TRANSPORT_VPN)?"VPN":"IP"));
   text(body,"USB OTG",15,muted);label(getPackageManager().hasSystemFeature("android.hardware.usb.host")?String.valueOf(getSystemService(UsbManager.class).getDeviceList().size()):t("off"));
   text(body,t("patch"),15,muted);label(Build.VERSION.SECURITY_PATCH);btn("refresh",this::draw,false);
  }
  if(page==4){
   btn("theme",()->{light=!light;prefs.edit().putBoolean("light",light).apply();draw();},true);
   for(int j=0;j<4;j++){final int ix=j;btn(s.optJSONArray("langs").optString(j),()->{lang=ix;prefs.edit().putInt("lang",ix).apply();draw();},false);}
   btn("notif",()->{if(Build.VERSION.SDK_INT>=33&&checkSelfPermission("android.permission.POST_NOTIFICATIONS")!=0)requestPermissions(new String[]{"android.permission.POST_NOTIFICATIONS"},8);else notifyLocal("notif");},false);
   text(body,t("mobile"),15,muted);
  }
  text(body,t("limit"),14,muted);setContentView(root);
 }
 public void onRequestPermissionsResult(int r,String[] p,int[] a){super.onRequestPermissionsResult(r,p,a);if(r==8&&a.length>0&&a[0]==0)notifyLocal("notif");else toast("off");}
 void notifyLocal(String k){
  if(!nm.areNotificationsEnabled()){toast("off");return;}
  nm.createNotificationChannel(new NotificationChannel("cs3","CyberShield",3));
  nm.notify(3,new Notification.Builder(this,"cs3").setSmallIcon(getApplicationInfo().icon).setContentTitle("CyberShield 4").setContentText(t(k)).build());
 }
 String sha(byte[] b)throws Exception{StringBuilder out=new StringBuilder();for(byte v:MessageDigest.getInstance("SHA-256").digest(b))out.append(String.format(Locale.ROOT,"%02x",v&255));return out.toString();}
 void save(String state,String h,String kind){
  db.execSQL("INSERT INTO events(state,sha,kind) VALUES(?,?,?)",new Object[]{state,h,kind});
  runOnUiThread(()->{if(!isDestroyed()){if(state.equals("warn")&&nm.areNotificationsEnabled())notifyLocal(state);draw();}});
 }
 double score(String host)throws Exception{
  String h=host.replaceFirst("^www\\.","");String[] words=h.split("\\.");if(words.length<2)throw new Exception();
  int max=0,digits=0,longest=0,run=0,vowels=0;Set<Character> chars=new HashSet<>();
  for(String w:words)max=Math.max(max,w.length());
  for(char c:h.toCharArray()){chars.add(c);if(Character.isDigit(c)){digits++;longest=Math.max(longest,++run);}else run=0;if("aeiou".indexOf(c)>=0)vowels++;}
  int[] f={h.length(),words.length,words[words.length-1].length(),max,words[words.length-2].length(),digits,Math.round(100f*digits/h.length()),h.length()-h.replace("-","").length(),chars.size(),vowels,longest};
  double total=0;JSONArray trees=model.getJSONArray("trees");
  for(int i=0;i<trees.length();i++){Object node=trees.get(i);while(node instanceof JSONArray){JSONArray x=(JSONArray)node;node=x.get(f[x.getInt(0)]<=x.getDouble(1)?2:3);}total+=((Number)node).doubleValue();}
  return 1/(1+Math.exp(-total));
 }
 void checkUrl(String u)throws Exception{
  if(u.length()>8192||u.contains("\\"))throw new Exception();
  java.net.URI uri=new java.net.URI(u.contains("://")?u:"https://"+u);
  String h=uri.getHost().toLowerCase(Locale.ROOT);
  if(!uri.getScheme().matches("(?i)https?"))throw new Exception();
  boolean risk=uri.getUserInfo()!=null||h.matches("[0-9.]+")||h.contains(":")||h.contains("xn--")||uri.getScheme().equalsIgnoreCase("http")||uri.getRawPath().length()+(uri.getRawQuery()==null?0:uri.getRawQuery().length())>200||(uri.getRawQuery()!=null&&uri.getRawQuery().matches("(?i).*https?(%3a|://).*"))||score(h)>=model.getDouble("threshold");
  save(risk?"warn":"info",sha(h.getBytes(StandardCharsets.UTF_8)),"URL");
 }
 void pick(int id){startActivityForResult(new Intent(Intent.ACTION_OPEN_DOCUMENT).setType("*/*").addCategory(Intent.CATEGORY_OPENABLE),id);}
 void create(int id,String name){startActivityForResult(new Intent(Intent.ACTION_CREATE_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE).setType(id==4?"application/json":"application/octet-stream").putExtra(Intent.EXTRA_TITLE,name),id);}
 SecretKey key(boolean make)throws Exception{
  KeyStore ks=KeyStore.getInstance("AndroidKeyStore");ks.load(null);
  if(ks.containsAlias("preview4"))return (SecretKey)ks.getKey("preview4",null);
  if(!make)throw new IOException();
  KeyGenerator gen=KeyGenerator.getInstance("AES","AndroidKeyStore");
  gen.init(new KeyGenParameterSpec.Builder("preview4",3).setBlockModes("GCM").setEncryptionPaddings("NoPadding").build());return gen.generateKey();
 }
 void transfer(int id,Uri u)throws Exception{
  File safe=new File(getFilesDir(),"safe");
  if(id==1||id==2){
   byte[] b=read(getContentResolver().openInputStream(u),16*1024*1024);
   String h=sha(b);
   if(id==2){
    Cipher c=Cipher.getInstance("AES/GCM/NoPadding");c.init(Cipher.ENCRYPT_MODE,key(true));
    android.util.AtomicFile af=new android.util.AtomicFile(safe);FileOutputStream o=af.startWrite();
    try{o.write(c.getIV());o.write(c.doFinal(b));af.finishWrite(o);}catch(Exception e){af.failWrite(o);throw e;}
    save("done",h,"backup");return;
   }
   String state=Arrays.equals(b,s.getString("marker").getBytes(StandardCharsets.UTF_8))||h.equals("275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f")?"warn":"info";
   String kind="SHA-256";
   if(b.length>2&&b[0]==80&&b[1]==75){
    File apk=File.createTempFile("inspect",".apk",getCacheDir());
    try{
     try(FileOutputStream o=new FileOutputStream(apk)){o.write(b);}
     PackageInfo pi=getPackageManager().getPackageArchiveInfo(apk.getPath(),PackageManager.GET_PERMISSIONS);
     if(pi==null)state="error";else{kind="APK";if(pi.requestedPermissions!=null)for(String perm:pi.requestedPermissions)if(perm.matches(".*\\.(READ_SMS|SEND_SMS|REQUEST_INSTALL_PACKAGES|SYSTEM_ALERT_WINDOW|RECORD_AUDIO)")){kind="apk";state="warn";}}
    }finally{if(!apk.delete())throw new IOException();}
   }
   save(state,h,kind);return;
  }
  byte[] result;
  if(id==3){
   byte[] b=read(new android.util.AtomicFile(safe).openRead(),17000000);
   Cipher c=Cipher.getInstance("AES/GCM/NoPadding");c.init(Cipher.DECRYPT_MODE,key(false),new GCMParameterSpec(128,b,0,12));result=c.doFinal(b,12,b.length-12);
  }else{
   JSONArray out=new JSONArray();
   try(Cursor q=db.rawQuery("SELECT utc,state,sha,kind FROM events ORDER BY id DESC LIMIT 1000",null)){
    while(q.moveToNext())out.put(new JSONObject().put("utc",q.getString(0)).put("state",q.getString(1)).put("sha256",q.getString(2)).put("kind",q.getString(3)).put("label",t(q.getString(1))));
   }result=out.toString().getBytes(StandardCharsets.UTF_8);
  }
  try(OutputStream stream=getContentResolver().openOutputStream(u,"wt")){stream.write(result);}
  if(result.length<=16777216){
   byte[] check=read(getContentResolver().openInputStream(u),16777216);
   if(!java.util.Arrays.equals(result,check))throw new IOException("Verification");
  }
  runOnUiThread(()->toast("done"));
 }
 protected void onActivityResult(int id,int r,Intent i){
  super.onActivityResult(id,r,i);if(r!=RESULT_OK||i==null||busy)return;
  busy=true;draw();new Thread(()->{try{transfer(id,i.getData());}catch(Exception ex){runOnUiThread(()->toast("error"));}finally{runOnUiThread(()->{busy=false;draw();});}}).start();
 }
}