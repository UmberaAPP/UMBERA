# Results

Computed from captures/ and audio/ only (results.json, results-skip8.json).

Balanced accuracy, % (50 = guessing). Sizes and timing: random forest / logistic regression / no training; p95 = 95th percentile of chance.

| group | pair | route | version | runs | forest | logreg | untrained | chance p95 | verdict | volume byte | without first 8 s: forest / logreg / p95 | kbit/s one way |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| demofix-a2i_direct | Android -> iPhone | direct | with the protection | 4 | 54.5 | 49.1 | 50.9 | 54.0 | above chance | no field | 52.4 / 48.6 / 55.3 | 114.7 |
| democtl-a2i_direct | Android -> iPhone | direct | control: switch off | 4 | 98.9 | 98.5 | 96.0 | 56.3 | above chance | no field | 98.8 / 98.7 / 53.6 | 127.5 |
| before-a2i_direct | Android -> iPhone | direct | older build | 3 | 98.2 | 97.1 | 92.8 | 54.3 | above chance | 98.9 | 98.1 / 97.3 / 56.5 | 130.7 |
| after-a2i_direct | Android -> iPhone | direct | constant bitrate only | 4 | 55.8 | 55.6 | 50.9 | 55.2 | above chance | 99.2 | 53.4 / 52.6 / 55.9 | 116.3 |
| demofix-i2a_direct | iPhone -> Android | direct | with the protection | 4 | 54.4 | 51.7 | 51.3 | 54.6 | within chance | no field | 51.9 / 46.3 / 55.0 | 134.4 |
| democtl-i2a_direct | iPhone -> Android | direct | control: switch off | 4 | 98.9 | 98.8 | 97.2 | 56.3 | above chance | no field | 99.0 / 98.4 / 54.4 | 124.4 |
| before-i2a_direct | iPhone -> Android | direct | older build | 4 | 87.8 | 84.6 | 50.2 | 55.1 | above chance | 99.3 | 86.3 / 84.2 / 57.2 | 135.9 |
| after-i2a_direct | iPhone -> Android | direct | constant bitrate only | 4 | 54.8 | 52.1 | 51.1 | 55.1 | within chance | 99.5 | 50.8 / 49.1 / 54.1 | 136.0 |
| before-i2i_direct | iPhone -> iPhone | direct | older build | 3 | 98.9 | 98.5 | 94.7 | 56.3 | above chance | 99.5 | 98.8 / 98.5 / 55.6 | 126.8 |
| after-i2i_direct | iPhone -> iPhone | direct | constant bitrate only | 2 | 44.2 | 43.7 | 51.8 | 58.7 | within chance | 99.2 | 49.7 / 50.0 / 56.9 | 136.0 |

Single recordings scatter around these means (per-run values are in results.json); one recording alone can reach 61% with the protection on.

