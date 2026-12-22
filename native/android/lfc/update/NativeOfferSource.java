package lfc.update;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.IOException;
import java.net.Proxy;
import java.net.URI;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.cert.CertificateFactory;
import java.util.Base64;
import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;

/** Fixed loopback test TLS metadata retrieval; no redirects, proxy or artifact download. */
public final class NativeOfferSource {
    private final URI origin;
    private final String channel,lane;
    private final SSLContext tls;
    public NativeOfferSource(String origin,String channel,String lane,String testCa)throws Exception{
        this.origin=new URI(origin);
        if(!"https".equals(this.origin.getScheme())||!"127.0.0.1".equals(this.origin.getHost())||
            this.origin.getPort()<1||this.origin.getPort()>65535||this.origin.getRawUserInfo()!=null||
            this.origin.getRawQuery()!=null||this.origin.getRawFragment()!=null||!this.origin.getPath().isEmpty()||
            channel==null||!channel.matches("development-test|bench-fixture-test")||
            lane==null||!lane.matches("staff-windows|attendee-staff-android|owner-windows|owner-android")||
            testCa==null||testCa.length()>24000)throw new IllegalArgumentException("Fixed test update source required");
        this.channel=channel;this.lane=lane;
        KeyStore store=KeyStore.getInstance(KeyStore.getDefaultType());store.load(null,null);
        try(ByteArrayInputStream in=new ByteArrayInputStream(Base64.getDecoder().decode(testCa))){
            store.setCertificateEntry("test-update-ca",CertificateFactory.getInstance("X.509").generateCertificate(in));
        }
        TrustManagerFactory factory=TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        factory.init(store);tls=SSLContext.getInstance("TLS");tls.init(null,factory.getTrustManagers(),null);
    }
    private HttpsURLConnection open(String fixedName)throws IOException{
        if(!fixedName.matches("[A-Za-z0-9][A-Za-z0-9_.-]{0,126}"))throw new IOException("Invalid fixed metadata name");
        HttpsURLConnection connection=(HttpsURLConnection)origin.resolve("/"+channel+"/"+fixedName).toURL().openConnection(Proxy.NO_PROXY);
        connection.setSSLSocketFactory(tls.getSocketFactory());connection.setInstanceFollowRedirects(false);
        connection.setConnectTimeout(3000);connection.setReadTimeout(3000);connection.setUseCaches(false);connection.setRequestMethod("GET");
        return connection;
    }
    private byte[] fetch(String extension,int limit)throws IOException{
        HttpsURLConnection connection=open(lane+extension);
        try{
            long deadline=System.nanoTime()+8000000000L;
            if(connection.getResponseCode()!=200)throw new IOException("Native metadata unavailable");
            long length=connection.getContentLengthLong();
            if(length==0||length>limit)throw new IOException("Native metadata size invalid");
            try(InputStream in=connection.getInputStream();ByteArrayOutputStream out=new ByteArrayOutputStream()){
                byte[] buffer=new byte[1024];int count;
                while((count=in.read(buffer,0,Math.min(buffer.length,limit+1-out.size())))!=-1){
                    if(out.size()+count>limit||System.nanoTime()>deadline)throw new IOException("Native metadata bound exceeded");
                    out.write(buffer,0,count);
                }
                if(out.size()==0||(length>=0&&out.size()!=length))throw new IOException("Incomplete metadata");
                return out.toByteArray();
            }
        }finally{connection.disconnect();}
    }
    public NativeOffer.Verified check(byte[] publicPoint,String hostKeyId,String hostPlatform,String installedVersion,
                                      String installedDigest,long minimumSequence,long now)throws Exception{
        byte[] receipt=fetch(".offer.json",4096),signature=fetch(".offer.p256",64);
        return NativeOffer.verifyP256(receipt,signature,publicPoint,hostKeyId,lane,channel,hostPlatform,
            installedVersion,installedDigest,minimumSequence,now);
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
        long lifetime=offer.expiresEpoch-now;if(lifetime<=0||lifetime>604800L)throw new IOException("Native receipt expired");
        long deadline=started+lifetime*1000000000L;
        if(System.nanoTime()-deadline>=0)throw new IOException("Native receipt expired");
        NativeStage.Result prior=NativeStage.existing(privateRoot,lane,offer);
        if(prior!=null)return new StageResult(prior);
        HttpsURLConnection connection=open(offer.name);
        try{
            if(connection.getResponseCode()!=200)throw new IOException("Native test artifact unavailable");
            try(InputStream in=connection.getInputStream()){
                return new StageResult(NativeStage.stage(privateRoot,lane,offer,in,connection.getContentLengthLong(),deadline));
            }
        }finally{connection.disconnect();}
    }

}
