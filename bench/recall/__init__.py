"""Detection recall and noise of the shipped rule packs, measured offline.

    /usr/bin/python3 -m bench.recall.stratus     # recall on the Stratus Red Team logs
    /usr/bin/python3 -m bench.recall.noise       # alerts per rule on ordinary CloudTrail

Both read public CloudTrail files, normalise them with the ingest pipeline and evaluate the
rules with the detection code of the product. See `README.md` in this folder.
"""
