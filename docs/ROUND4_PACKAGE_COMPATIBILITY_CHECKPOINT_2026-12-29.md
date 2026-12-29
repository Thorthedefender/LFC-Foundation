# Round 4 package compatibility checkpoint — December 29

This is static, nonexecuting package review, not deployment evidence.
The earlier package readiness report is historical; its same-version
collision findings were resolved by three distinct unsigned working
versions. Current independently reproduced unsigned package identities:

| Component | Exact working source | Version | SHA-256 |
|---|---|---|---|
| Staff | cfead3f8815fb4f55fb1d8ff62ee2786b2978463 | dev.39 | 49923d45257ab102d89b7ab21c4ce9057bbee61334e724280e3f026502808a69 |
| Reg | dc1869c6ca65cbfa0e5f5afce0659a87a5d3454e | dev.34 | e091c26e4fc784fa27d5d2698ada906385c97b98cdc67a2952a3de6b90c91fa6 |
| Website | 3e6ffcf96e121168338c503a54f9284eb6947f55 | dev.39 | 0e5def0a2e61b8f2f625e9d5e8914da5f4165f660d0a83bcbff253c8fafa444a |

Website 011.39 updates the previous unsigned local dev.39 witness;
the earlier dev.39 bytes have never been signed or published. No
changes to the actual approved channel. All seven working branch heads
were independently checked before review (Website subsequently
advanced only by 011.39). 68 tracked pin/summary/build metadata blobs
matched exact Git blobs. The previously published Foundation core
and currently pinned Master service38 still match their locally
reproduced archive bytes.

## Actual static comparison (not admission)

Read the actual unsigned Staff39 and Registration34 archives as ZIP
data, comparing packaged contract hashes directly to existing Website
consumer metadata. All 11 checked common-runtime contract digests match,
and the eight corresponding local contract copies checked also match
where present. The two packaged Foundation metadata entries still match
the Website's exact existing Foundation record. Registration's existing
event-reference contract checksum matches the Staff39 packaged
event-reference bytes. Thus the reviewed contract bytes have not
changed in these particular lanes; package identities have changed.

The Master consumer's Staff and Registration summary contracts are
different from the new owning packaged copies, each solely in the
single exact provider-version value:
- Staff39 owning summary SHA-256
  50cc2fd3d71b8f07f1d467bb892b80e932f426d51a8182a281447c0ca40213e0;
  consumer still identifies Staff38, SHA-256
  8fafb439f1ce24eb244fb39b2894b65191dee8fc1ff349f2b4186b516772ca92.
- Reg34 owning summary SHA-256
  0170b2cb95ba3c9616bb6e3abc056b16483e2a63ad1facfc450f521ee465f74a;
  consumer still identifies Reg33, SHA-256
  eb93f2c39f344c2fe7a9ed58439cc604f388572af0224267e82a0f140022d2a2.

The Master and Registration provider metadata and Website common-runtime
metadata still refer to the previously reviewed artifacts. Current
native client source includes older independently reviewed dependency
metadata as well. Not every historical embedded pin is a current
runtime dependency; review the documented active consumers in context.
A matching contract alone cannot establish a compatible coordinated
release; a new build or changed embedded provenance produces new bytes
and needs exact review. No pins, authorities, cryptographic verification
or deployment inputs were changed during this review; no admission,
network, credential, signing or installation exercise was performed.

## Remaining gates

The isolated server target selection is still pending. Native builds
remain blocked on reviewed exact toolchain prerequisites and artifact
inputs, and the existing branches' locally verified source is not a
signed release. Owner approval and separate acceptance are needed for
the actual server setup, native installation, and owner-controlled
credential enrollment. Round 4 business work can continue independently.
