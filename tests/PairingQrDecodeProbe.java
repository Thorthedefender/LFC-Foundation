import com.google.zxing.BinaryBitmap;
import com.google.zxing.PlanarYUVLuminanceSource;
import com.google.zxing.common.HybridBinarizer;
import com.google.zxing.qrcode.QRCodeReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
public final class PairingQrDecodeProbe {
    public static void main(String[] args)throws Exception{
        List<String> matrix=Files.readAllLines(Path.of(args[0]),StandardCharsets.US_ASCII);
        String expected=Files.readString(Path.of(args[1]),StandardCharsets.US_ASCII);
        int n=matrix.size(),scale=4,width=n*scale;
        if(n<29||n>85)throw new AssertionError("QR size");
        byte[] pixels=new byte[width*width];
        for(int y=0;y<width;y++){
            String row=matrix.get(y/scale);
            if(row.length()!=n)throw new AssertionError("QR matrix");
            for(int x=0;x<width;x++)pixels[y*width+x]=(byte)(row.charAt(x/scale)=='1'?0:255);
        }
        PlanarYUVLuminanceSource source=new PlanarYUVLuminanceSource(pixels,width,width,0,0,width,width,false);
        String actual=new QRCodeReader().decode(new BinaryBitmap(new HybridBinarizer(source))).getText();
        if(!expected.equals(actual))throw new AssertionError("Independent QR decode mismatch");
        System.out.println("Independent ZXing decoded exact canonical synthetic QR.");
    }
}
