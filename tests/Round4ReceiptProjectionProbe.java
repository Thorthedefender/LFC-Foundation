package lfc.android;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;
import lfc.android.api.Json;
import lfc.android.api.WalletData;

/** Render a selected disposable receipt without a live session or network. */
public final class Round4ReceiptProjectionProbe {
    public static void main(String[] args)throws Exception{
        Object value=Json.parse(Files.readAllBytes(Path.of(args[0])));
        System.out.print(WalletData.receipt((Map<?,?>)value,args[1]));
    }
}
