package lfc.update;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.FilterInputStream;
import java.io.IOException;
import java.net.Proxy;
import java.net.URI;
import java.net.Socket;
import java.net.InetAddress;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.cert.CertificateFactory;
import java.util.Base64;
import java.util.function.BooleanSupplier;
import java.util.Arrays;
import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocketFactory;
import javax.net.ssl.SSLSocket;
import lfc.bench.BenchProfile;
import javax.net.ssl.TrustManagerFactory;

/** Fixed test TLS offer retrieval and staging only. A private LAN needs a verified v2 bench profile. */
public final class NativeOfferSource {
    private final URI origin;
    private final String channel,lane;
    private final SSLSocketFactory tls;
    private final BenchProfile profile;
    private final BooleanSupplier valid;
    public NativeOfferSource(String origin,String channel,String lane,String testCa)throws Exception{
        this(origin,channel,lane,testCa,null,new BooleanSupplier(){public boolean getAsBoolean(){return true;}});
    }
    public NativeOfferSource(BenchProfile profile,BooleanSupplier valid)throws Exception{
        this(profile.origin("port_update"),profile.updateChannel(),profile.audience(),profile.certificateBase64(),profile,valid);
    }
    private NativeOfferSource(String origin,String channel,String lane,String testCa,BenchProfile profile,BooleanSupplier valid)throws Exception{
        this.origin=new URI(origin);this.profile=profile;this.valid=valid;
        if(!"https".equals(this.origin.getScheme())||(profile==null?!"127.0.0.1".equals(this.origin.getHost()):!profile.hasUpdate()||!BenchProfile.privateIPv4(this.origin.getHost())||!lane.matches("attendee-staff-android|owner-android"))||
            this.origin.getPort()<1||this.origin.getPort()>65535||this.origin.getRawUserInfo()!=null||
            this.origin.getRawQuery()!=null||this.origin.getRawFragment()!=null||!this.origin.getPath().isEmpty()||
            channel==null||!channel.matches("development-test|bench-fixture-test")||
            lane==null||!lane.matches("staff-windows|attendee-staff-android|owner-windows|owner-android")||
            testCa==null||testCa.length()>24000||valid==null)throw new IllegalArgumentException("Fixed test update source required");
        this.channel=channel;this.lane=lane;
        KeyStore store=KeyStore.getInstance(KeyStore.getDefaultType());store.load(null,null);
        try(ByteArrayInputStream in=new ByteArrayInputStream(Base64.getDecoder().decode(testCa))){
            store.setCertificateEntry("test-update-ca",CertificateFactory.getInstance("X.509").generateCertificate(in));
        }
        TrustManagerFactory factory=TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        factory.init(store);SSLContext context=SSLContext.getInstance("TLS");context.init(null,factory.getTrustManagers(),null);
        tls=profile==null?context.getSocketFactory():new StrictTls(context.getSocketFactory());
    }
    private static final class StrictTls extends SSLSocketFactory {
        private final SSLSocketFactory delegate;StrictTls(SSLSocketFactory value){delegate=value;}
        private Socket strict(Socket socket)throws IOException{if(!(socket instanceof SSLSocket))throw new IOException("TLS socket required");((SSLSocket)socket).setEnabledProtocols(new String[]{"TLSv1.3"});return socket;}
        public String[] getDefaultCipherSuites(){return delegate.getDefaultCipherSuites();}
        public String[] getSupportedCipherSuites(){return delegate.getSupportedCipherSuites();}
        public Socket createSocket(Socket s,String h,int p,boolean c)throws IOException{return strict(delegate.createSocket(s,h,p,c));}
        public Socket createSocket(String h,int p)throws IOException{return strict(delegate.createSocket(h,p));}
        public Socket createSocket(String h,int p,InetAddress local,int lp)throws IOException{return strict(delegate.createSocket(h,p,local,lp));}
        public Socket createSocket(InetAddress h,int p)throws IOException{return strict(delegate.createSocket(h,p));}
        public Socket createSocket(InetAddress h,int p,InetAddress local,int lp)throws IOException{return strict(delegate.createSocket(h,p,local,lp));}
        public Socket createSocket()throws IOException{return strict(delegate.createSocket());}
    }
    private void active()throws IOException{
        if(!valid.getAsBoolean()||(profile!=null&&System.currentTimeMillis()/1000L>=profile.expiresEpoch()))throw new IOException("Native offer profile expired");
    }
    private void verifiedConnection(HttpsURLConnection connection,String content)throws Exception{
        active();
        if(profile==null)return;
        String type=connection.getContentType();
        if(!content.equals(type)||connection.getHeaderField("Content-Encoding")!=null||connection.getHeaderField("Transfer-Encoding")!=null||
            connection.getHeaderField("Set-Cookie")!=null)throw new IOException("Native offer response denied");
        byte[] actual=connection.getServerCertificates()[0].getEncoded();
        if(!Arrays.equals(actual,Base64.getDecoder().decode(profile.certificateBase64())))throw new IOException("Native offer certificate changed");
    }
    public NativeOffer.Verified checkBound()throws Exception{
        if(profile==null)throw new IOException("Signed update profile required");
        return check(profile.updatePoint(),profile.updateHostKeyId(),profile.updateHostPlatform(),"0.1.0-dev.0",ZERO,profile.updateSequence(),System.currentTimeMillis()/1000L);
    }
    public StageResult stageBound(Path root)throws Exception{
        if(profile==null)throw new IOException("Signed update profile required");
        return stageTest(root,profile.updatePoint(),profile.updateHostKeyId(),profile.updateHostPlatform(),"0.1.0-dev.0",ZERO,profile.updateSequence(),System.currentTimeMillis()/1000L);
    }
    private static final String ZERO="0000000000000000000000000000000000000000000000000000000000000000";
    private void context(byte[] point,String key,String host,String version,String digest,long floor)throws Exception{
        active();
        if(profile!=null&&(!Arrays.equals(point,profile.updatePoint())||!profile.updateHostKeyId().equals(key)||!profile.updateHostPlatform().equals(host)||
            !"0.1.0-dev.0".equals(version)||!ZERO.equals(digest)||floor!=profile.updateSequence()))throw new IOException("Exact signed update context required");
    }
    private HttpsURLConnection open(String fixedName)throws IOException{
        active();
        if(!fixedName.matches("[A-Za-z0-9][A-Za-z0-9_.-]{0,126}"))throw new IOException("Invalid fixed metadata name");
        HttpsURLConnection connection=(HttpsURLConnection)origin.resolve("/"+channel+"/"+fixedName).toURL().openConnection(Proxy.NO_PROXY);
        connection.setSSLSocketFactory(tls);connection.setInstanceFollowRedirects(false);
        connection.setConnectTimeout(3000);connection.setReadTimeout(3000);connection.setUseCaches(false);connection.setRequestMethod("GET");
        return connection;
    }
    private byte[] fetch(String extension,int limit)throws Exception{
        HttpsURLConnection connection=open(lane+extension);
        try{
            long deadline=System.nanoTime()+8000000000L;
            if(connection.getResponseCode()!=200)throw new IOException("Native metadata unavailable");
            verifiedConnection(connection,extension.equals(".offer.json")?"application/json":"application/octet-stream");
            long length=connection.getContentLengthLong();
            if(length==0||length>limit)throw new IOException("Native metadata size invalid");
            try(InputStream in=connection.getInputStream();ByteArrayOutputStream out=new ByteArrayOutputStream()){
                byte[] buffer=new byte[1024];int count;
                while((count=in.read(buffer,0,Math.min(buffer.length,limit+1-out.size())))!=-1){
                    active();if(out.size()+count>limit||System.nanoTime()>deadline)throw new IOException("Native metadata bound exceeded");
                    out.write(buffer,0,count);
                }
                if(out.size()==0||(length>=0&&out.size()!=length))throw new IOException("Incomplete metadata");
                return out.toByteArray();
            }
        }finally{connection.disconnect();}
    }
    public NativeOffer.Verified check(byte[] publicPoint,String hostKeyId,String hostPlatform,String installedVersion,
                                      String installedDigest,long minimumSequence,long now)throws Exception{
        context(publicPoint,hostKeyId,hostPlatform,installedVersion,installedDigest,minimumSequence);
        byte[] receipt=fetch(".offer.json",4096),signature=fetch(".offer.p256",64);
        NativeOffer.Verified offer=NativeOffer.verifyP256(receipt,signature,publicPoint,hostKeyId,lane,channel,hostPlatform,
            installedVersion,installedDigest,minimumSequence,now);
        if(profile!=null&&(!profile.updateReleaseId().equals(offer.releaseId)||!profile.updateManifestSha256().equals(offer.manifestSha256)||
            offer.sequence!=profile.updateSequence()))throw new IOException("Native offer is outside the exact signed cohort");
        active();return offer;
    }
    /** Explicit test-only staging result; never returns a launch/installer capability. */
    public static final class StageResult {
        public final String status,name,version;
        public final long sequence;
        private StageResult(NativeStage.Result result){
            status=result.status;name=result.name;version=result.version;sequence=result.sequence;
        }
        public boolean installAllowed(){return false;}
    }

    /** Recheck the two signed metadata files, then stage only the exact signed
     * APK bytes in a fresh caller-owned app-private directory. Never install. */
    public StageResult stageTest(Path privateRoot,byte[] publicPoint,String hostKeyId,String hostPlatform,String installedVersion,
                                 String installedDigest,long minimumSequence,long now)throws Exception{
        if(!lane.matches("attendee-staff-android|owner-android"))throw new IOException("Android staging lane required");
        long started=System.nanoTime();
        NativeOffer.Verified offer=check(publicPoint,hostKeyId,hostPlatform,installedVersion,installedDigest,minimumSequence,now);
        long lifetime=(profile==null?offer.expiresEpoch:Math.min(offer.expiresEpoch,profile.expiresEpoch()))-now;if(lifetime<=0||lifetime>604800L)throw new IOException("Native receipt expired");
        long deadline=started+lifetime*1000000000L;
        if(System.nanoTime()-deadline>=0)throw new IOException("Native receipt expired");
        NativeStage.Result prior=NativeStage.existing(privateRoot,lane,offer);
        if(prior!=null){active();return new StageResult(prior);}
        HttpsURLConnection connection=open(offer.name);
        try{
            if(connection.getResponseCode()!=200)throw new IOException("Native test artifact unavailable");
            verifiedConnection(connection,"application/octet-stream");
            try(InputStream in=new FilterInputStream(connection.getInputStream()){
                @Override public int read(byte[] bytes,int start,int len)throws IOException{active();return super.read(bytes,start,len);}
            }){
                return new StageResult(NativeStage.stage(privateRoot,lane,offer,in,connection.getContentLengthLong(),deadline,valid));
            }
        }finally{connection.disconnect();}
    }

}
