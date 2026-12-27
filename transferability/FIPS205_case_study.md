# Transferability Assessment Using a Standardised Hash-Based Signature Scheme

## Case selection

The Bitcoin case has one property that must be controlled for: its evidence is unusually rich, because a scanner was run and its records were archived. A framework that only classifies material containing an experiment risks describing that experiment instead of testing the rules. We therefore apply the same rules to a document with no experimental record, FIPS 205, the stateless hash-based digital signature standard (SLH-DSA) [4]. The object differs in kind: a standard states what conforming implementations must satisfy, not what any implementation achieves, and its claims are structured as normative requirements, security-category assignments and explicit qualifications.

## Sources and claim identification

The evidence base is the final standard as published, plus one document it delegates to. Twelve excerpts were registered with locators and retrieval dates (`FIPS205_source_register.csv`); every claim below is anchored to at least one of them, and nothing was scored from secondary summaries. Claims were extracted in the form the document asserts them and assigned a target before any dimension was scored: whether the document states the claim (`documentary`), whether a stated result follows from stated premises (`mathematical`), whether an experiment supports it (`empirical`), whether a concrete implementation satisfies it (`implementation`), or whether its origin and approval history can be confirmed (`provenance`). This field, `claim_target`, does not enter the decision rules; it fixes what the auditor is evaluating. Without it, the same sentence can be scored as verified or as unsupported depending on an unstated reading. It changed the coding of this case substantially: most statements in a standard are documentary, and verifying them says correspondingly little about security.

## Applying the framework

Thirteen claims were scored on the five dimensions and decided by the same rule engine used in §6; `verify_case.py` recomputes all thirteen states from the dimension columns and fails on any mismatch.

**Table T1.** Document-level audit of FIPS 205. *Target* is `claim_target`; *State* is produced by the rules of §3. No state was assigned by hand.

| ID | Target | Audited statement (abridged) | State |
|---|---|---|---|
| F01 | documentary | twelve parameter sets are approved | Verified within scope |
| F02 | documentary | n = 16/24/32 map to categories 1/3/5 | Verified within scope |
| F03 | documentary | designed for the stated categories, ≤2⁶⁴ signatures per key | Verified within scope |
| F03b | mathematical | the listed sets *attain* those categories | Conditional |
| F04 | documentary | strength is a resource comparison, not a single number | Verified within scope |
| F05 | documentary | security rests on preimage resistance and related properties | Verified within scope |
| F06 | documentary | message binding adds requirements the categories do not cover | Verified within scope |
| F07 | documentary | conformance does not ensure an implementation is secure | Verified within scope |
| F07b | implementation | a conforming implementation is secure in deployment | Insufficient evidence |
| F08a | documentary | the standard delegates additional parameter sets to SP 800-230 | Verified within scope |
| F08b | documentary | SP 800-230 proposes six further sets, ≤2²⁴ signatures, not for general use | Verified within scope (draft only) |
| F08c | provenance | those additional sets have received final approval | Insufficient evidence |
| F09 | documentary | selected functions in the category 3/5 SHA2 sets moved from SHA-256 to SHA-512 | Verified within scope |

Three outcomes are methodologically important.

F03b is the case's only conditional judgement and the point at which the category claim is located. The standard states that its sets *are claimed to be* at least as secure as a generic block cipher of prescribed key size [S03, S04], a comparative assertion supported by the cryptanalytic record rather than by the document. We did not recompute that record, so the premise is unverified and the state is Conditional rather than Verified.

The F08 group separates a citation from a fact. The standard cites SP 800-230 for additional approved parameter sets [S08]; that citation is documentary and verifiable. The cited document exists publicly only as an initial public draft, published 2026-04-13 with its comment period closed and no final version in its history [S11]; the draft proposes six additional sets for levels 1, 3 and 5, limited to 2²⁴ signatures per key and explicitly not approved for general-purpose use. F08b is therefore verified *within the draft*, while F08c is a provenance gap: the absence of a final approval instrument, not the absence of a file. This is where separating `provenance` from `integrity` matters in practice. An earlier revision of this case recorded the item as "document not obtained", which misdescribed both the evidence and the gap.

F09 illustrates why locators matter as much as quotations. The change is stated in the change list of Appendix A—four functions (H_msg, PRF_msg, H and T_ℓ) in the SHA2 sets for categories 3 and 5, with PRF left on SHA-256 and the SHAKE sets untouched—and the instantiation itself is normative in §11.2.2. An earlier summary compressed this to "categories 3/5 use SHA-512", which overstates the scope of the change and mislocates its support.

## Transferability and limitations

The rules transferred without modification: no threshold, priority or dimension definition was adjusted for this case. The only adaptation was the documentary reading of the integrity sub-checks, where parameter consistency becomes agreement between a stated count and the table it points to, and the duplicate and index checks are marked not applicable rather than silently passed. The resulting spread of states across targets—documentary claims verifying, a mathematical claim conditional, an implementation claim and a provenance claim insufficient—is preliminary evidence of document-level transferability. It is not evidence of cross-system validity. One further document, chosen because it is public and well specified, cannot establish generality, and the distribution reported here (ten verified, one conditional, two insufficient, none inconsistent) reflects what a standard says about itself rather than the framework's discrimination. No claim in this table was found contradicted by the record; that is an absence of contrary evidence, not an audit opinion on SLH-DSA.
