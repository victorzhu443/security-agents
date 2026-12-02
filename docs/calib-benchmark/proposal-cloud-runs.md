# Proposal: running the benchmark gate and agent runs off the laptop

Everything was read on 2026-12-02 from public pages; no account was created and nothing was run.
Every number carries a tag: **[P]** from the provider's pricing or documentation page, **[E]** my
estimate, **[M]** measured on the laptop (from the brief), **[S]** read in the installed Harbor
0.27.0 package source. Links are in the last section.

## Recommendation

1. **First, at no cost: stop rebuilding.** Build each image once, tag it, set
   `[environment] docker_image` in each task, and keep the images (larger VM disk, or compressed
   copies on the Mac's own disk). This removes the 149 summed build minutes **[M]** from every gate,
   at least 50 minutes of wall time **[E]**, and it is a prerequisite for any cloud option.
2. **Then: Modal sandboxes (Starter plan) with the images in one private GitHub Container Registry
   repository**, after a one-hour trial that fits inside the free credit.
   - **Expected cost: $0 to $42 a month net [E]** for a month with four gates and one full agent
     run (120 to 360 trials), after Modal's $30 monthly credit **[P]**. If every trial hit every
     time limit the month would cost about $122 net **[E]**. Image storage: $0 **[P]** while
     GitHub's "currently free" policy holds.
   - **What it buys:** a 70-task gate in roughly 10 to 35 minutes at 70 parallel, or 20 to 65
     minutes at 20 parallel **[E]**, against 3 h 15 min for 61 tasks **[M]**; and a 40-trial agent
     cell in about an hour of wall time, against an estimated 3 to 8 hours at 3 at a time on the
     laptop (16 GB VM, 4 GB per container) **[E]**.
3. **Why not Daytona, which is cheaper per hour:** on its first two tiers the network policy cannot
   be changed per sandbox and the always-allowed list includes PyPI and GitHub **[P]**, so an agent
   could fetch the upstream fix; 70 parallel sandboxes at 4 GiB needs Tier 3, a $500 top-up **[P]**.

## Comparison

Rate is for one sandbox of 2 vCPU and 4 GiB (my sizing assumption; the brief fixes only the 4 GB).

| Backend | $/sandbox-hour | Free credit | Parallel limit | Prebuilt image path | Network control in Harbor [S] |
|---|---|---|---|---|---|
| **Modal** | **$0.238** [E from P: $0.00003942/core-s, 1 core = 2 vCPU; $0.00000667/GiB-s] | $30/month, Starter $0/month [P] | 250 containers on Starter [P] | `Image.from_registry`, optional `registry_secret` [S]; pulled once, then cached [P] | off, or allowlist by hostname |
| Daytona | $0.166 [E from P: $0.0504/vCPU-h, $0.0162/GiB-h] | $200 once [P] | Tier 2 (card + $25): 100 vCPU, 200 GiB RAM, 300 GiB disk, so 30 to 50 sandboxes [E from P]; Tier 3 ($500): about 125 [E from P]; per sandbox max 4 vCPU, 8 GB, 10 GB disk [P] | snapshot from registry image; tag must be pinned, not `latest` [P] | off, or allowlist (single-container tasks only) |
| E2B | $0.166 [E from P: $0.000014/vCPU-s, $0.0000045/GiB-s] | $100 once (Hobby) [P] | Hobby: 10, 1-hour sessions; Pro $150/month: 100, 24 hours [P] | one template per image via `from_image` [S] | off, or allowlist by hostname |
| Runloop | $0.320 [E from P: $0.108/CPU-h, $0.0252/GB-h, disk $0.00034/GB-h] | $50 once [P] | trial: 3 running; paid cap not published [P] | not checked | off, or allowlist by hostname |
| EC2 (one VM per trial) | $0.096 for m7i-flex.large, Harbor's default type [S]; price from a third-party tracker, not AWS | none assumed | AWS vCPU quota, not checked | Docker pull on each new VM [E] | off only |

Harbor's sandbox page lists 32 remote backends besides local Docker, all present in 0.27 **[P][S]**: ack, aca-sandbox, beam,
blaxel, boxd, cua-cloud, cwsandbox, daytona, e2b, ec2, gke, hf-sandbox, hyperbrowser, islo,
langsmith, modal, mosaic, novita, opensandbox, openshift, prime, runloop, runta, sail, sbx,
skypilot, smol, snowflake, superserve, tensorlake, use-computer, vercel; local: docker, podman,
apple-container, singularity (and kata, in the source only). Only the five above were costed.

**What Harbor's documentation says.** Prebuilt images: "Users can prebuild a Docker image, host it
on a container registry like Docker Hub or GitHub Packages" and reference it with
`[environment].docker_image`; "most providers prefer the prebuilt image over building from the
`environment/` directory"; the directory may then be omitted **[P]**. The source confirms an image
is used unless `--force-build` is set and a Dockerfile exists **[S]**. Parallelism: `-n` /
`--n-concurrent` "Limit concurrent trials", default 4; the Daytona example uses `-n 32`; "remote
providers free local resources and support higher concurrency" **[P]**. Separate verifier: with no
verifier image Harbor "starts a fresh copy of the agent environment", using
`[environment].docker_image` with `tests/` uploaded **[P]**; the page names no provider list, and
the source creates the verifier through the same backend as the agent **[S]**.

**Where to keep 70 images.** Assumption: 1 to 3 GB each as Docker reports them, 70 to 210 GB in
total with no shared layers (upper bound); registries store compressed layers, 28 to 126 GB **[E]**.

| Store | Public | Private | Limits |
|---|---|---|---|
| GitHub Container Registry | free [P] | "storage and bandwidth ... currently free", one month's notice of change [P]. If that ended: 500 MB and 1 GB transfer included on Free, then $0.25/GB stored and $0.50/GB transferred [P] | none published for size |
| Docker Hub | unlimited, fair use [P] | Personal $0: 1 private repository; Pro $11/month ($9 annual): unlimited, fair use [P] | pulls on Personal: "100 pulls/hr" on the pricing page, 200 per 6 hours in the docs (they disagree) [P] |
| Modal image cache | n/a | no storage price listed [P] | not published |
| Daytona snapshots | n/a | disk rate $0.000108/GiB-h after 5 GiB [P]; whether snapshots are billed at it is unclear | inactive after 2 weeks unused [P] |

A public repository would publish the benchmark's tasks; private is the safer default **[E]**.

## Arithmetic

**(a) One gate, 70 tasks.** 70 tasks x 2 legs = 140 trials **[M]**. Sandbox time per trial is not
measured directly; from the last gate, 195 min wall minus 50 to 149 min of builds leaves 46 to 145
min for 122 trials at 4 to 6 at a time, so 1.5 to 7 min each; I use **2 to 8 min [E]**.
- Sandbox-hours: 140 x 2 to 8 min = 280 to 1,120 min = **4.7 to 18.7 h [E]**.
- Cost: Modal 4.7 to 18.7 x $0.238 = **$1.11 to $4.44**; Daytona or E2B x $0.166 = $0.77 to $3.09
  **[E]**. Ceiling, every verifier at its 30-minute limit: 140 x 0.5 h = 70 h, $16.66 on Modal **[E]**.
- Wall time at 20 parallel: 280 to 1,120 / 20 = 14 to 56 min, plus start-up and the slowest trial:
  **20 to 65 min [E]**. At 70 parallel: two waves of 70, 4 to 16 min plus the same tail:
  **10 to 35 min [E]**. The first run also imports 70 images at the provider; that time is unknown.
- One-time: 70 builds, 149 x 70/61 = 171 summed minutes **[E]**, and an upload of 28 to 126 GB:
  40 minutes at 100 Mbit/s for the low end, about 14 hours at 20 Mbit/s for the high end **[E]**.

**(b) One agent cell, 40 tasks x 1 trial, sandbox only.** Typical trial: 10 to 30 min agent plus 2
to 8 min verifier = 12 to 38 min **[E]**; limit 60 min **[M]**.
- 40 x 12 to 38 min = 8 to 25.3 h. Modal: **$1.90 to $6.03**, ceiling 40 h = $9.52. Daytona or E2B:
  **$1.32 to $4.20**, ceiling $6.62 **[E]**.
- Full plan, 3 arms x 40 tasks x 1 to 3 trials = 120 to 360 trials: Modal $5.71 to $54.26 typical,
  $28.56 to $85.68 at the limits **[E]**.
- Month used in the recommendation: 4 gates ($4.44 to $17.76) + one full plan ($5.71 to $54.26) =
  $10 to $72, less $30 credit = **$0 to $42 [E]**.

**(c) Image storage per month.** GHCR, public or private: **$0 [P]** under the current policy; if
it ended, 28 to 210 GB x $0.25 = $7 to $52.50 **[E from P]**. Docker Hub: $0 (one private
repository holding 70 tags) or $11 on Pro **[P]**. Daytona snapshots, if billed at the disk rate:
70 to 210 GiB x $0.079/GiB-month = $5.50 to $16.60 **[E]**.

**No-cloud step.** Disk: 70 to 210 GB if only the base image layer is shared, which is my
assumption; the VM disk is 40 GB **[M]**, so either a 100 to 250 GB VM disk or compressed copies
(28 to 126 GB **[E]**) on the Mac's disk, loaded six at a time. Saving per gate: 149 summed build
minutes **[M]**, which at 3 builds at a time is at least 50 minutes of wall time, about a quarter
of the gate **[E]**; loading saved images back costs an estimated 10 to 30 s each **[E]**.

## Risks and unknowns

- **Verdicts depend on the backend.** Modal runs sandboxes under gVisor or its VM runtime **[S]**;
  E2B uses micro-VMs (general knowledge, not from the pages read). A test suite that passes in local Docker may not behave the same, so the gate must be
  re-run on whichever backend the agent runs use.
- **Network isolation.** Modal documents `block_network=True` and domain-based outbound policies
  **[P]**; it does not say whether DNS stays open when the network is blocked. Daytona Tier 1 and 2
  cannot override network policy per sandbox **[P]**; whether Harbor's `no-network` is then refused
  or silently weaker is not documented.
- **x86-64.** Modal: `from_registry` defaults to `linux/amd64` **[P]**. Daytona states AMD64 only
  for local images. E2B and Runloop do not state an architecture on the pages read.
- **Time limits.** Modal sandboxes default to 5 minutes and allow up to 24 hours **[P]**; Harbor
  requests 24 hours **[S]**. E2B Hobby stops at 1 hour **[P]**.
- **Not found:** Modal's sandbox-specific limit (its pricing page says 250 containers, another
  Modal page says 100), Modal image storage price, maximum CPU and memory per Modal sandbox,
  whether the image import is billed, and private GHCR pulls on Modal (Docker Hub, ECR and ACR are
  documented, GHCR only as a public registry). Modal bills `max(request, actual)` **[P]**, so
  bursts above 1 core cost more than my rate. Hosted Harbor (`--launch`) publishes no price and
  does not accept local task directories **[P]**. Harbor's pages describe the current release, not
  0.27 specifically; I checked the points above against the installed 0.27.0 source.
- **Local unknowns:** real image sizes, real per-trial time, upload speed.

**A one-hour trial (under $2 of the $30 credit [E]) must check:** (1) push the smallest, a median
and the largest image to private GHCR; record compressed size and upload time; (2) Modal pulls them
with a registry secret; time the first and the cached start; (3) run both gate legs with the
separate verifier for those three tasks and compare verdicts and test counts with local Docker;
(4) from inside a `no-network` sandbox try a DNS lookup, pypi.org and github.com, then confirm the
model API host is reachable when allow-listed; (5) `uname -m`; (6) hold one sandbox for 65
minutes; (7) start 20, then 70 idle sandboxes and watch for limit errors; (8) read the bill:
dollars per sandbox-hour against $0.238, and whether the import was charged.

## Sources (all read 2026-12-02)

- Harbor: [sandboxes](https://docs.harborframework.com/sandboxes/pre-integrated-sandboxes),
  [task environment](https://docs.harborframework.com/tasks/environment.md),
  [separate verifier](https://docs.harborframework.com/tasks/separate-verifier.md),
  [network policies](https://docs.harborframework.com/tasks/network-policies.md),
  [resources](https://docs.harborframework.com/tasks/resources.md),
  [run a job](https://docs.harborframework.com/jobs/run-a-job.md),
  [hosted jobs](https://docs.harborframework.com/hosted-harbor/submitting-jobs.md)
- Modal: [pricing](https://modal.com/pricing), [sandboxes](https://modal.com/docs/guide/sandbox),
  [sandbox resources](https://modal.com/docs/guide/sandbox-resources),
  [networking](https://modal.com/docs/guide/sandbox-networking),
  [registry images](https://modal.com/docs/guide/existing-images),
  [private registries](https://modal.com/docs/guide/private-registries)
- Daytona: [pricing](https://www.daytona.io/pricing), [limits](https://www.daytona.io/docs/en/limits/),
  [network limits](https://www.daytona.io/docs/en/network-limits/),
  [snapshots](https://www.daytona.io/docs/en/snapshots/),
  [sandboxes](https://www.daytona.io/docs/en/sandboxes/), [billing](https://www.daytona.io/docs/en/billing/)
- E2B: [pricing](https://e2b.dev/pricing), [rate limits](https://docs.e2b.dev/sandbox/rate-limits),
  [base image](https://docs.e2b.dev/template/base-image)
- Runloop: [pricing](https://www.runloop.ai/pricing)
- EC2 price (third party): [m7i-flex.large](https://instances.vantage.sh/aws/ec2/m7i-flex.large)
- GitHub: [Packages billing](https://docs.github.com/en/billing/concepts/product-billing/github-packages),
  [included usage](https://docs.github.com/en/billing/reference/product-usage-included),
  [pricing calculator](https://github.com/pricing/calculator)
- Docker Hub: [pricing](https://www.docker.com/pricing/), [usage and limits](https://docs.docker.com/docker-hub/usage/)
