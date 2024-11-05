# Prerequisites

To run it on development machine, these packages could be missing

```sh
pip install netaddr Pyro4 sqlitedict sqlitedict sqlitedict ruamel.yaml
```
# legend

.jobs.sqlite.good => seem to have all jobs with received_at field
.jobs.sqlite.bad => seem to have job_id 96127 without received_at field

# Run

```sh
pytest-3 fwjobs_test.py
```
with verbose output and prints

```sh
pytest-3 -s --verbose fwjobs_test.py
```