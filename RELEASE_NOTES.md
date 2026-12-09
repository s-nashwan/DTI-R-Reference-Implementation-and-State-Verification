# DTI-R reference release 2.0.0

This candidate accompanies the revised manuscript *Privacy-preserving IoT authentication through transactional ratcheting of dynamic temporary identifiers*.

- The device reconstructs the request after restart from the retained record without a saved nonce or request cache.
- The release provides the reference implementation, regression tests, state checker, ProVerif models and native results, and the recorded host timings. These timing results correspond to the manuscript and are not replaced by later validation runs.
- The reference tests cover software state recovery. They do not establish durability on physical flash or in a deployed database, or resistance to storage rollback.

The archival DOI is pending. Use the DOI for the exact version after deposit.
