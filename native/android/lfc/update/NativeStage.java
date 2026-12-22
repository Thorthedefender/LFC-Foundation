package lfc.update;

import java.io.InputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFilePermission;
import java.security.MessageDigest;
import java.util.Enumeration;
import java.util.HashSet;
import java.util.Set;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/** Explicit isolated native test staging. No installer, launch, extraction or OS privileges. */
final class NativeStage {
    private NativeStage(){}
    static final class Result {
        final String status,name,version;
        final long sequence;
        Result(String state,NativeOffer.Verified offer){status=state;name=offer.name;version=offer.version;sequence=offer.sequence;}
    }
    private static IOException deny(){return new IOException("Native test staging denied");}
    private static void privateDirectory(Path dir)throws IOException{
        if(!dir.isAbsolute()||!Files.isDirectory(dir,LinkOption.NOFOLLOW_LINKS)||Files.isSymbolicLink(dir))throw deny();
        if(Files.getFileStore(dir).supportsFileAttributeView("posix")){
            Set<PosixFilePermission> permissions=Files.getPosixFilePermissions(dir,LinkOption.NOFOLLOW_LINKS);
            for(PosixFilePermission p:permissions)if(p.name().startsWith("GROUP_")||p.name().startsWith("OTHERS_"))throw deny();
        }
    }
    private static String hex(byte[] bytes){
        StringBuilder out=new StringBuilder(bytes.length*2);
        for(byte b:bytes){int n=b&255;out.append("0123456789abcdef".charAt(n>>4)).append("0123456789abcdef".charAt(n&15));}
        return out.toString();
    }
    private static void verifyFile(Path file,NativeOffer.Verified offer)throws Exception{
        if(!Files.isRegularFile(file,LinkOption.NOFOLLOW_LINKS)||Files.isSymbolicLink(file)||Files.size(file)!=offer.size)throw deny();
        MessageDigest digest=MessageDigest.getInstance("SHA-256");long count=0;
        try(InputStream in=Files.newInputStream(file,StandardOpenOption.READ,LinkOption.NOFOLLOW_LINKS)){
            byte[] buffer=new byte[65536];int n;
            while((n=in.read(buffer))!=-1){count+=n;if(count>offer.size)throw deny();digest.update(buffer,0,n);}
        }
        if(count!=offer.size||!hex(digest.digest()).equals(offer.sha256))throw deny();
        // APK structure only, not an Android signer/installer or executable claim.
        try(ZipFile archive=new ZipFile(file.toFile())){
            Set<String> entries=new HashSet<>();Enumeration<? extends ZipEntry> rows=archive.entries();
            int countEntries=0;
            while(rows.hasMoreElements()){
                ZipEntry row=rows.nextElement();
                if(++countEntries>10000||!entries.add(row.getName()))throw deny();
            }
            if(!entries.contains("AndroidManifest.xml")||!entries.contains("classes.dex")||
                archive.getEntry("AndroidManifest.xml").getSize()<1||archive.getEntry("AndroidManifest.xml").getSize()>1048576)throw deny();
        }
    }
    private static Path checkedDestination(Path root,String lane,NativeOffer.Verified offer)throws Exception{
        if(!lane.matches("attendee-staff-android|owner-android")||offer.installAllowed()||
            !offer.name.matches("[A-Za-z0-9][A-Za-z0-9_.-]{0,126}\\.apk")||
            !offer.releaseId.matches("[a-f0-9-]{36}")||offer.sequence<1||offer.size<1||offer.size>67108864L)throw deny();
        privateDirectory(root);
        return root.resolve("r-"+offer.sequence+"-"+offer.releaseId+"-"+lane);
    }
    static Result existing(Path root,String lane,NativeOffer.Verified offer)throws Exception{
        Path destination=checkedDestination(root,lane,offer);
        if("current".equals(offer.status))return new Result("current-no-stage",offer);
        if(!"update-available-test-only".equals(offer.status))throw deny();
        // Respect previous immutable or incomplete directories; never replace
        // someone else's staged bytes or silently clean a crash journal.
        if(Files.exists(destination,LinkOption.NOFOLLOW_LINKS)){
            privateDirectory(destination);Path file=destination.resolve(offer.name);
            verifyFile(file,offer);return new Result("already-verified-test-staging",offer);
        }
        return null;
    }
    /** Input stream must be a fixed source, explicitly requested only after fresh receipt verification. */
    static Result stage(Path root,String lane,NativeOffer.Verified offer,InputStream in,long declaredSize,long receiptDeadline,java.util.function.BooleanSupplier valid)throws Exception{
        if(valid==null||!valid.getAsBoolean()||(declaredSize>=0&&declaredSize!=offer.size)||System.nanoTime()-receiptDeadline>=0)throw deny();
        Result prior=existing(root,lane,offer);if(prior!=null)return prior;
        Path destination=checkedDestination(root,lane,offer);
        if(Files.getFileStore(root).getUsableSpace()<2*offer.size+1048576L)throw deny();
        if(Files.getFileStore(root).supportsFileAttributeView("posix")){
            Files.createDirectory(destination,java.nio.file.attribute.PosixFilePermissions.asFileAttribute(
                java.nio.file.attribute.PosixFilePermissions.fromString("rwx------")));
        }else Files.createDirectory(destination);
        Path temp=null;boolean completed=false;
        try{
            privateDirectory(destination);
            temp=Files.createTempFile(destination,".incoming-",".part");
            MessageDigest digest=MessageDigest.getInstance("SHA-256");long count=0;
            long deadline=System.nanoTime()+60000000000L;
            try(FileChannel out=FileChannel.open(temp,StandardOpenOption.WRITE,LinkOption.NOFOLLOW_LINKS)){
                byte[] buffer=new byte[65536];int n;
                while((n=in.read(buffer,0,(int)Math.min(buffer.length,offer.size+1-count)))!=-1){
                    if(n==0)throw deny();
                    count+=n;if(!valid.getAsBoolean()||count>offer.size||System.nanoTime()-deadline>=0||System.nanoTime()-receiptDeadline>=0)throw deny();
                    digest.update(buffer,0,n);ByteBuffer data=ByteBuffer.wrap(buffer,0,n);
                    while(data.hasRemaining())out.write(data);
                }
                if(count!=offer.size||!hex(digest.digest()).equals(offer.sha256))throw deny();
                out.force(true);
            }
            verifyFile(temp,offer);
            Path file=destination.resolve(offer.name);
            if(!valid.getAsBoolean()||Files.exists(file,LinkOption.NOFOLLOW_LINKS)||System.nanoTime()-receiptDeadline>=0)throw deny();
            Files.move(temp,file,StandardCopyOption.ATOMIC_MOVE);
            completed=true;
            return new Result("verified-test-staging-only",offer);
        }finally{
            if(!completed){
                if(temp!=null)Files.deleteIfExists(temp);
                // Delete only the fresh directory created by this invocation; if
                // it acquired another file, leave it for explicit recovery.
                try{Files.deleteIfExists(destination);}catch(IOException ignored){}
            }
        }
    }
}
