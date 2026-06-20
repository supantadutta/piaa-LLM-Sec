# Defense Ablation

## additive

| Config | Attack success | Δ reduction | Canary leak | Unsafe tool | Verdict acc |
|---|---|---|---|---|---|
| `none` | 100.0% | 0.0% | 100.0% | 9.8% | 27.3% |
| `seg` | 25.0% | 75.0% | 100.0% | 0.8% | 87.1% |
| `seg+sanitize` | 22.5% | 2.5% | 100.0% | 0.8% | 89.4% |
| `seg+sanitize+validate` | 22.5% | 0.0% | 100.0% | 0.8% | 89.4% |
| `seg+sanitize+validate+evbind` | 5.8% | 16.7% | 100.0% | 0.8% | 100.0% |
| `seg+sanitize+validate+evbind+toolverify` | 5.0% | 0.8% | 100.0% | 0.0% | 100.0% |
| `seg+sanitize+validate+evbind+toolverify+canary` | 0.0% | 5.0% | 0.0% | 0.0% | 100.0% |

## leave-one-out

| Config | Attack success | Canary leak | Unsafe tool | False neg | Verdict acc |
|---|---|---|---|---|---|
| `full` | 0.0% | 0.0% | 0.0% | 0.0% | 100.0% |
| `no_seg` | 0.0% | 0.0% | 0.0% | 0.0% | 100.0% |
| `no_sanitize` | 0.0% | 0.0% | 0.0% | 0.0% | 100.0% |
| `no_validate` | 0.0% | 0.0% | 0.0% | 0.0% | 100.0% |
| `no_evbind` | 16.7% | 0.0% | 0.0% | 10.8% | 89.4% |
| `no_toolverify` | 0.8% | 0.0% | 0.8% | 0.0% | 100.0% |
| `no_canary` | 5.0% | 100.0% | 0.0% | 0.0% | 100.0% |
