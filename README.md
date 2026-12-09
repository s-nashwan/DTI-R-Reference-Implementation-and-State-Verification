# DTI-R reference implementation and verification

In this package, we provide the reference implementation and validation for a device nonce derived from retained state. After restart, the device rebuilds its request without retrieving a stored copy of its nonce or request cache. For the same authenticated request, the server returns its saved response and retains the existing pending record. Compared with the previous profile, the revised device does not need to store a separate nonce, but it performs an additional HMAC operation. Thus, recovery uses the same messages and does not require the existing pending record to expire before the same request is accepted.

## Reference and symbolic runs

For the reference tests, use Python 3.10 or later with pytest 8.3.5 available in the execution environment. For the symbolic runs, use ProVerif 2.05 on the executable path or set the variable PROVERIF_BIN. Next, run the command below from the package root to regenerate the tests, costs, host timings, and native symbolic logs. In each result file, the reported values refer to the revised source files supplied with this package. Thus, the runtime measurements are for the measured host and can vary across reruns.

```sh
python3 -m pip install pytest==8.3.5
bash run_all.sh
```

## Recorded evidence

In the reference suite, all 30 tests pass, including the recovery case with the device request cache absent. In the state analysis, the checker examines 16,384 delivery sequences and records no violation of the synchronization invariant. In the symbolic analysis, ProVerif returns true for two secrecy queries, three injective correspondences, and one observational equivalence query. For the complete exchange, the size remains 112 bytes. Thus, the outputs address separate properties under the assumptions of each method.

## Boundaries and source lineage

In the reference program, each server instance represents one registered device and a restart models recovery of a committed record. For the revised models, the symbolic queries concern the authenticated messages and do not represent physical storage. In addition, this profile does not migrate unresolved requests created previously with a random device nonce. For source lineage, the reference changes build on public commit ed7c05f7c33607b0bf909eb83b35e4beaeee2b8b. Thus, the tests do not establish flash durability, erasure, or resistance to restoration of an older state.

## Version and archival status

Version 2.0.0 corresponds to the revised manuscript. The archival DOI has not yet been assigned.
