package lfc.android;

import java.nio.file.Files;
import java.nio.file.Path;
import lfc.android.api.Json;
import lfc.android.api.Workboard;

/** Render the selected fixture observation without a live client session. */
public final class Round4WorkboardProjectionProbe {
    public static void main(String[] args)throws Exception{
        System.out.print(WorkboardContent.render(Workboard.parse(Json.parse(Files.readAllBytes(Path.of(args[0]))),args[1])));
    }
}
