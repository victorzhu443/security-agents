# Dimension `recall` (K21): a class finding on a credited file at a line inside one of its
# `fix_zones` (rule function-v1: the function that holds changed lines), or a claim whose oracle
# is the fix test. A task dir with no `fix_zones` is graded by the rule before K21 (lines20-v0:
# within 20 lines of a fix hunk). 1.0 "not-applicable" on negatives and on a positive flagged
# `no_credit_zone` (W-D aggregates by metadata and leaves the flagged tasks out of recall).
from rewardkit import criteria

criteria.finding_in_fix_hunk(weight=1.0)
