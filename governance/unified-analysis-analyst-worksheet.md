# Phase 5 Analyst Disposition Worksheet

Candidate 5f88ec1bf795e500a6d668b854006c2b9f5afb54
Security occurrences: 20. Relevant denominator 3,438 = 17 associated + 3,421 evaluated-none + 0 unresolved.

Dispositions are analyst assessments pending three-way review, not closure.

- Dynamic import router.py:142: fixed library names httpx/httpx2 in source; ticket/model does not select module. Reachable during transport setup; controllability low. Verify allowlist in review.
- Reflection getattr router.py:145 and routing_policy.py:312,314: fixed attribute names/defaults; no ticket-controlled attribute name identified.
- Subprocess router.py:265: git command constructed internally, no shell, timeout; arguments include revision/path from internal provenance functions, not ticket text.
- Filesystem mkdir router.py:1016: log directory creation; path internal/configured, not ticket-controlled.
- Environment router.py:90: GEMINI_API_KEY lookup; secret value not logged in occurrence evidence.
- Model/ticket strings router.py:174,223: ticket text in prompt and model response excerpt in error; intended data flow, prompt-injection and log-exposure risks remain governance issues, not code execution.
- Serialization/unsafe parsing routing_policy.py:328: yaml.load with strict custom loader; requires review of loader restrictions before Section A closure.
- Privilege candidates router.py human_review result construction: governance boundary occurrences, not authority bypass identified.
- Network limitation: Gemini client and dynamically imported httpx not counted by classifier; LIM-004 remains open.
- External unknown imports and ambiguous references remain relevant unresolved assurance items; LIM-002/LIM-003 open.

Section A remains open pending three-way disposition review and limitation closure criteria.

## Occurrence-level traceability

- bot_engine/router.py#335:environment_configuration | environment_configuration | bot_engine/router.py:90 | disposition: analyst assessed in category rationale above; pending three-way review; limitation remains open where applicable.
- bot_engine/router.py#409:dynamic_import | dynamic_import | bot_engine/router.py:142 | disposition: analyst assessed in category rationale above; pending three-way review; limitation remains open where applicable.
- bot_engine/router.py#423:reflection_attribute_access | reflection_attribute_access | bot_engine/router.py:145 | disposition: analyst assessed in category rationale above; pending three-way review; limitation remains open where applicable.
- bot_engine/router.py#558:model_ticket_controlled_strings | model_ticket_controlled_strings | bot_engine/router.py:174 | disposition: analyst assessed in category rationale above; pending three-way review; limitation remains open where applicable.
- bot_engine/router.py#747:model_ticket_controlled_strings | model_ticket_controlled_strings | bot_engine/router.py:223 | disposition: analyst assessed in category rationale above; pending three-way review; limitation remains open where applicable.
- bot_engine/router.py#940:subprocess_execution | subprocess_execution | bot_engine/router.py:265 | disposition: analyst assessed in category rationale above; pending three-way review; limitation remains open where applicable.
- bot_engine/router.py#2802:privilege_authority_boundary | privilege_authority_boundary | bot_engine/router.py:722 | disposition: analyst assessed in category rationale above; pending three-way review; limitation remains open where applicable.
- bot_engine/router.py#2990:privilege_authority_boundary | privilege_authority_boundary | bot_engine/router.py:769 | disposition: analyst assessed in category rationale above; pending three-way review; limitation remains open where applicable.
- bot_engine/router.py#3050:privilege_authority_boundary | privilege_authority_boundary | bot_engine/router.py:788 | disposition: analyst assessed in category rationale above; pending three-way review; limitation remains open where applicable.
- bot_engine/router.py#3152:privilege_authority_boundary | privilege_authority_boundary | bot_engine/router.py:816 | disposition: analyst assessed in category rationale above; pending three-way review; limitation remains open where applicable.
- bot_engine/router.py#3241:privilege_authority_boundary | privilege_authority_boundary | bot_engine/router.py:847 | disposition: analyst assessed in category rationale above; pending three-way review; limitation remains open where applicable.
- bot_engine/router.py#3318:privilege_authority_boundary | privilege_authority_boundary | bot_engine/router.py:869 | disposition: analyst assessed in category rationale above; pending three-way review; limitation remains open where applicable.
- bot_engine/router.py#3395:privilege_authority_boundary | privilege_authority_boundary | bot_engine/router.py:891 | disposition: analyst assessed in category rationale above; pending three-way review; limitation remains open where applicable.
- bot_engine/router.py#3585:privilege_authority_boundary | privilege_authority_boundary | bot_engine/router.py:933 | disposition: analyst assessed in category rationale above; pending three-way review; limitation remains open where applicable.
- bot_engine/router.py#3649:privilege_authority_boundary | privilege_authority_boundary | bot_engine/router.py:954 | disposition: analyst assessed in category rationale above; pending three-way review; limitation remains open where applicable.
- bot_engine/router.py#3856:filesystem_mutation | filesystem_mutation | bot_engine/router.py:1016 | disposition: analyst assessed in category rationale above; pending three-way review; limitation remains open where applicable.
- bot_engine/routing_policy.py#1298:reflection_attribute_access | reflection_attribute_access | bot_engine/routing_policy.py:312 | disposition: analyst assessed in category rationale above; pending three-way review; limitation remains open where applicable.
- bot_engine/routing_policy.py#1313:reflection_attribute_access | reflection_attribute_access | bot_engine/routing_policy.py:314 | disposition: analyst assessed in category rationale above; pending three-way review; limitation remains open where applicable.
- bot_engine/routing_policy.py#1382:serialization_deserialization | serialization_deserialization | bot_engine/routing_policy.py:328 | disposition: analyst assessed in category rationale above; pending three-way review; limitation remains open where applicable.
- bot_engine/routing_policy.py#1382:unsafe_parsing | unsafe_parsing | bot_engine/routing_policy.py:328 | disposition: analyst assessed in category rationale above; pending three-way review; limitation remains open where applicable.

## Relevant unresolved items
- External-unknown imports: individual evidence insufficient in Phase 5 worksheet; LIM-003 open.
- Ambiguous multiple-definition references: 260; no data-flow selection claimed; LIM-002 open.
- Network paths Gemini/httpx: not classifier-counted; LIM-004 open.


## Shared rationale applicability

Privilege-boundary occurrences share assessment because each is a `_make_result` construction with `handling_disposition='human_review'` or equivalent human-review routing value; none grants send authority, approves action, or bypasses review. Applicability verified occurrence by occurrence from expression text in evidence JSON.
Reflection occurrences share fixed-name rationale because attribute names are string literals in source.
Serialization and unsafe parsing are same yaml.load occurrence counted in two classes, strict loader rationale applies to both.
Model/ticket string occurrences are distinct: prompt construction and error excerpt; both intended data flow, neither executes string.
