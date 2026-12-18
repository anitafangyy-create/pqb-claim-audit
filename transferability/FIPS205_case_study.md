# Transferability Assessment Using a Standardised Hash-Based Signature Scheme

## Case selection

The Bitcoin case is favourable to the framework in one respect that must be controlled for: its evidence is unusually rich, because a scanner was run and its records were archived. A framework that only classifies material containing an experiment risks being a description of that experiment. We therefore apply the same rules to a document with no experimental record at all: FIPS 205, the stateless hash-based digital signature standard (SLH-DSA) [4]. The object differs in kind — a standard states what conforming implementations must satisfy, not what any implementation achieves — and its claims are structured as normative requirements, security-category assignments and explicit qualifications.

## Sources and claim identification

The evidence base is the final standard as published, plus one document it delegates to. Twelve excerpts were registered with locators and retrieval dates (`FIPS205_source_register.csv`); every claim below is anchored to at least one of them, and nothing was scored from secondary summaries. Claims were extracted in the form the document asserts them, then classified by *what the claim is about* before any dimension was assigned: whether the document states it (`documentary`), whether a stated result follows from stated premises (`mathematical`), whether an experiment supports it (`empirical`), whether a concrete implementation satisfies it (`implementation`), or whether its origin and approval history can be confirmed (`provenance`). This field, `claim_target`, does not enter the decision rules; it fixes what the auditor is evaluating, and without it the same sentence can be scored as verified or as unsupported depending on an unstated reading. It changed the coding of this case substantially: most statements in a standard are documentary, and verifying them says correspondingly little about security.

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

Three outcomes carry the methodological weight.

F03b is the case's only conditional judgement, and it is where the categories actually live: the standard states that its sets *are claimed to be* at least as secure as a generic block cipher of prescribed key size [S03, S04], a comparative assertion whose support is the cryptanalytic record rather than the document. We did not recompute that record, so the premise is unverified and the state is Conditional rather than Verified.

The F08 group separates a reference from a fact. The standard cites SP 800-230 for additional approved parameter sets [S08]; that citation is documentary and verifiable. The cited document exists publicly only as an initial public draft, published 2026-04-13 with its comment period closed and no final version in its history [S11]; the draft proposes six additional sets for levels 1, 3 and 5, limited to 2²⁴ signatures per key and explicitly not approved for general-purpose use. So F08b is verified *within the draft*, F08c is a provenance gap, and the gap is the absence of a final approval instrument — not the absence of a file. This is the practical payoff of separating `provenance` from `integrity`: an earlier revision of this case recorded the item as "document not obtained", which misdescribed both the evidence and the gap.

F09 shows why locators matter as much as quotes. The change is stated in the change list of Appendix A — four functions (H_msg, PRF_msg, H and T_ℓ) in the SHA2 sets for categories 3 and 5, with PRF left on SHA-256 and the SHAKE sets untouched — and the instantiation itself is normative in §11.2.2. An earlier summary compressed this to "categories 3/5 use SHA-512", which overstates the scope of the change and mislocates its support.

## Transferability and limitations

The rules transferred without modification: no threshold, priority or dimension definition was adjusted for this case, and the only change was the documentary reading of the integrity sub-checks, where parameter consistency becomes agreement between a stated count and the table it points to, and the duplicate and index checks are marked not applicable rather than silently passed. That the same rules produced a span of states across targets — documentary claims verifying, a mathematical claim conditional, an implementation claim and a provenance claim insufficient — is preliminary evidence of document-level transferability. It is not evidence of cross-system validity: one further document, chosen because it is well specified and public, cannot establish generality, and the distribution reported here (ten verified, one conditional, two insufficient, none inconsistent) is a property of what a standard says about itself, not a measure of the framework's discrimination. No claim in this table was found contradicted by the record; that is an absence of contrary evidence, not an audit opinion on SLH-DSA.