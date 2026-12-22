"""Generate public-only test update config at build time; no production mode."""
from pathlib import Path
import base64,json,re


def load(path):
    if path is None:return None
    raw=json.loads(Path(path).read_text())
    fields={"origin","channel","host_platform","host_key_id","p256_public_point","baseline_version",
            "baseline_sha256","minimum_sequence","test_ca_file"}
    if type(raw) is not dict or set(raw)!=fields:raise ValueError("Exact public native update fixture fields required.")
    if (type(raw["origin"]) is not str or not re.fullmatch(r"https://127\.0\.0\.1:[0-9]{1,5}",raw["origin"]) or
            not 1<=int(raw["origin"].rsplit(":",1)[1])<=65535 or
            raw["channel"] not in ("development-test","bench-fixture-test") or
            raw["host_platform"] not in ("linux-x86_64-cpython312","linux-armv7-cpython312","linux-aarch64-cpython312","linux-armv7-cpython313") or
            type(raw["baseline_version"]) is not str or not re.fullmatch(r"0\.1\.0-dev\.(0|[1-9][0-9]{0,5})",raw["baseline_version"]) or
            type(raw["minimum_sequence"]) is not int or not 0<=raw["minimum_sequence"]<=2147483647):
        raise ValueError("Invalid test update fixture context.")
    for field in ("host_key_id","baseline_sha256"):
        if type(raw[field]) is not str or not re.fullmatch(r"[a-f0-9]{64}",raw[field]):raise ValueError("Exact fixture digest required.")
    if type(raw["p256_public_point"]) is not str or not re.fullmatch(r"04[a-f0-9]{128}",raw["p256_public_point"]):
        raise ValueError("Exact uncompressed public point required.")
    with Path(raw["test_ca_file"]).open("rb") as stream:cert=stream.read(16001)
    if not 1<=len(cert)<=16000 or not re.fullmatch(rb"-----BEGIN CERTIFICATE-----\r?\n[A-Za-z0-9+/=\r\n]+-----END CERTIFICATE-----\r?\n?",cert):
        raise ValueError("Only a public fixture CA certificate may enter the build.")
    return raw|{"ca":base64.b64encode(cert).decode("ascii")}


def java_source(path,package,lane):
    if package not in ("lfc.android","lfc.owner.android") or lane not in ("attendee-staff-android","owner-android"):
        raise ValueError("Fixed Android lane required.")
    if (package,lane) not in (("lfc.android","attendee-staff-android"),("lfc.owner.android","owner-android")):
        raise ValueError("Android lane mismatch.")
    config=load(path)
    if config is None:
        return f'package {package}; final class FixtureUpdateConfig {{ static boolean enabled(){{return false;}} static String check(){{return "No approved test update channel configured.";}} static String stage(java.nio.file.Path root){{return "No approved test update channel configured.";}} }}'
    q=lambda name:json.dumps(config[name])
    point=bytes.fromhex(config["p256_public_point"])
    encoded=base64.b64encode(point).decode("ascii")
    source=f"new lfc.update.NativeOfferSource({q('origin')},{q('channel')},{json.dumps(lane)},{q('ca')})"
    args=(f"java.util.Base64.getDecoder().decode({json.dumps(encoded)}),{q('host_key_id')},{q('host_platform')},"
          f"{q('baseline_version')},{q('baseline_sha256')},{config['minimum_sequence']}L,System.currentTimeMillis()/1000L")
    return (
        f"package {package}; final class FixtureUpdateConfig {{ static boolean enabled(){{return true;}} "
        f"static String check() throws Exception {{lfc.update.NativeOfferSource source={source};"
        f"lfc.update.NativeOffer.Verified result=source.check({args});"
        f"return \"Test fixture baseline: \"+{q('baseline_version')}+\"\\nVerified offer: \"+result.version+\"\\n\"+result.status+\"\\nSequence: \"+result.sequence+\"\\nNo installation; OS signing still required.\"; }}"
        f"static String stage(java.nio.file.Path root) throws Exception {{lfc.update.NativeOfferSource source={source};"
        f"lfc.update.NativeOfferSource.StageResult result=source.stageTest(root,{args});"
        f"return \"Test fixture baseline: \"+{q('baseline_version')}+\"\\nStaging: \"+result.status+\"\\nArtifact: \"+result.name+\"\\nVersion: \"+result.version+\"\\nNo installation; OS signing still required.\"; }} }}"
    )


def cpp_source(path,lane):
    if lane not in ("staff-windows","owner-windows"):raise ValueError("Fixed Windows lane required.")
    config=load(path)
    if config is None:
        return '#pragma once\n#include <string>\ninline std::string lfc_fixture_update_check(){return "No approved test update channel configured.";}\ninline std::string lfc_fixture_update_stage(){return "No approved test update channel configured.";}\n'
    q=lambda name:json.dumps(config[name])
    point=",".join("0x%02x"%v for v in bytes.fromhex(config["p256_public_point"]))
    port=int(config["origin"].rsplit(":",1)[1])
    # Native WinHTTP uses normal Windows certificate trust; never add the fixture
    # CA to the OS store or bypass hostname/certificate validation. Test portable
    # readers use the independently supplied CA.
    return (
        '#pragma once\n#include <array>\n#include <chrono>\n#include "update_winhttp.hpp"\n#include "update_cng.hpp"\n#include "update_win_store.hpp"\n'
        'inline std::string lfc_fixture_update_check(){\n'
        f'const std::array<unsigned char,65> key={{{point}}};\n'
        f'lfc::update::WinHttpOfferSource source({port},{q("channel")});\n'
        'auto now=std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch()).count();\n'
        f'auto result=lfc::update::check_p256_metadata(source,key,{q("host_key_id")},{json.dumps(lane)},{q("channel")},{q("host_platform")},'
        f'{q("baseline_version")},{q("baseline_sha256")},{config["minimum_sequence"]},now,lfc::update::CngP256{{}});\n'
        f'return std::string("Test fixture baseline: ")+{q("baseline_version")}+"\\nVerified offer: "+result.version+"\\n"+result.status+"\\nSequence: "+std::to_string(result.sequence)+"\\nNo installation; OS signing still required.";\n'
        '}\n'
        'inline std::string lfc_fixture_update_stage(){\n'
        f'const std::array<unsigned char,65> key={{{point}}};\n'
        f'lfc::update::WinHttpOfferSource source({port},{q("channel")});lfc::update::CngP256 crypto;\n'
        f'auto storage=lfc::update::native_test_stage_store({json.dumps(lane)});\n'
        f'auto result=lfc::update::stage_p256_offer(source,*storage,key,{q("host_key_id")},{json.dumps(lane)},{q("channel")},{q("host_platform")},'
        f'{q("baseline_version")},{q("baseline_sha256")},{config["minimum_sequence"]},'
        '[]{return std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch()).count();},crypto,crypto);\n'
        f'return std::string("Test fixture baseline: ")+{q("baseline_version")}+"\\nStaging: "+result.status+"\\nArtifact: "+result.name+"\\nVersion: "+result.version+"\\nNo installation; OS signing still required.";\n'
        '}\n'
    )
