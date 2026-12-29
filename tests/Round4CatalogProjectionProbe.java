package lfc.android;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;
import lfc.android.api.Json;
import lfc.android.api.AttendeeFlow;

/** Render one public catalog fixture with the actual typed mobile projection. */
public final class Round4CatalogProjectionProbe {
    public static void main(String[] args)throws Exception {
        Object value=Json.parse(Files.readAllBytes(Path.of(args[0])));
        for(AttendeeFlow.Tier tier:AttendeeFlow.catalogRows(((Map<?,?>)value).get("tiers"))) {
            System.out.println(tier.id+"\t"+tier.price+"\t"+tier.remaining+"\t"+tier.displayedLimit());
            System.out.println(tier.toString());
            System.out.println(tier.quantityHint());
        }
    }
}
