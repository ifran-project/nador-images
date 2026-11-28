# NADOR Images

Source and Dockerfiles for the monitoring containers used by [NADOR](https://github.com/ifran-project/nador). Deployment image pins live in NADOR, not in this repository.

| Source | Purpose |
| --- | --- |
| `controller/` | Deploys and removes external probe workloads. |
| `latency-probe/`, `throughput-probe/`, `user-plane-path/` | TCP RTT, per-UE N3 throughput, and interface counters. |
| `amf-sniffer/`, `smf-sniffer/`, `ue-mapper/` | Control-plane observations and UE, session, and slice mapping. |
| `oai-gnb-metrics-parser/`, `kpi-calculator-oai/` | OAI log parsing and KPI calculation. |
| `packet-pairer/` | Matches gNB and UPF RTT observations for the same packet. |
| `rnti-mapper/` | Maps each RNTI to its RAN UE id, IMSI and UE name (`ran_ue_info`) for Grafana joins on RNTI. |

## Build and publish

[`images.json`](images.json) lists the Dockerfiles, build contexts, and GHCR names for the standard images. For example, build the latency probe from the repository root:

```bash
docker build --platform linux/amd64 -f latency-probe/Dockerfile -t nador-latency:local .
```

The standard workflow builds changed components on pull requests and publishes successful `main` builds to [GHCR](https://github.com/orgs/ifran-project/packages). Each image is tagged only with the commit it was built from, `sha-<commit>`, so a tag never moves: use that tag, or a digest, to select an exact image. With the `MONITORING_REPO_TOKEN` secret set, each `main` build also opens a pull request on NADOR's `develop` branch with the new digests.

`versions/` keeps the records of the earlier named versions (`2026w43`, `multi-upf`...); those tags stay published, but new builds no longer get one.

The legacy injector and standalone throughput images are retired. Current Nador deployments use the external controller and throughput probe.

Build checks do not replace live network validation. The external controller and probes were tested on single-gNB OAI RFsim and OCUDU ZMQ using the image versions pinned by NADOR.

Original contributions are licensed under the [BSD 3-Clause Clear License](LICENSE). Inherited code and dependencies retain their original licenses.
