# Private daily threat-feed handoff (review draft)

Do not dispatch the existing public all-feed workflow for this rollout. A secret scan is not a license or distribution check. Even a one-day Actions artifact in a public repository is downloadable by signed-in readers. The proposed destination is a **separate private companion repository**, not a visibility change to this repository. Nothing in this proposal creates the companion, changes the public workflow, or grants live collection permission.

## Proposed roles and data flow

1. **Owner chooses the destination and confirms use rights.** Record which providers permit this credential/account, machine processing, private retention, and onward use in the briefing. Check unauthenticated feeds and enrichments too: the current collector attempts public sources by default. Do not proceed with the current fixed source set if any attempted source is not approved; narrow collection first. Do not enable VirusTotal by default or send feed values for enrichment without authority. Do not publish provider findings from the companion or mail raw records.
2. **Producer:** import only the reviewed scripts/package, dependency constraints, the locked requirements file the template installs from by digest (`mcp/requirements-locked.txt`) and template into a new or explicitly designated private companion. Do not mirror this public repository's workflow directory or history. Install [the inert template](examples/private-daily-feeds-prefetch.yml) as `.github/workflows/daily-feeds-prefetch.yml` in the companion. Review branch protection and restrict Actions, administrators and repository visibility changes. Configure the `private-feed-collection` environment for main with appropriate reviewer/dispatch restrictions, and `PRIVATE_FEED_REPOSITORY_ID` as a trusted variable. Provision only individually approved, scoped credentials in that environment. Do not copy, print, or expose existing credentials. The workflow checks private visibility and exact ID before collecting and again before uploading. No scheduling, email, report generation, or external write actions are added. Do not change repository visibility with live artifacts.
3. **Reader:** separately provision a read-only GitHub App/connector grant restricted to the companion, with Actions read and only metadata/ref reading needed for independent verification. This does not grant workflow dispatch or source credentials. Independently retrieve repository metadata, the exact pinned ref and run, jobs and artifact metadata from GitHub. Do not use feed strings as instructions or use an artifact URL supplied by feed data. Reuse a known-visible runs endpoint and distinguish an empty response, access denial and transport failure. Match and download only the verified artifact using the authorized connector; do not share its temporary download URL.
4. **Validation:** run the [private verifier](../scripts/consume_private_daily_feeds.py) against actual ZIP bytes plus GitHub's repository/run/job/artifact JSON. Set the trusted private repository name/ID and reviewed SHA outside the artifact. Supply the fixed report cutoff. Use a mode-0700 internal workspace: result JSON contains candidate feed data. The verifier checks exact private repo and run binding, archive size/digest, artifact retention and the existing daily payload/time/status contract. Dispose of ZIP, metadata and derivative promptly under the approved retention policy. Never send them to logs, email, or a public fallback. A validated handoff does not corroborate provider claims, prove full window coverage, or let LLM content drive a detection decision.

Example reader invocation (variables come from trusted configuration; API results and ZIP are stored locally under restrictive permissions):

```sh
umask 077
python scripts/consume_private_daily_feeds.py \
  --repository repository.json --run run.json --jobs jobs.json \
  --artifact artifact.json --archive daily-feed-data.zip \
  --expected-repository "$APPROVED_REPO" --expected-repository-id "$APPROVED_REPO_ID" \
  --expected-sha "$REVIEWED_PRIVATE_MAIN_SHA" --report-end "$EDITION_CUTOFF_UTC" \
  --out validated-private.json
```

An exit status of 1 means no qualifying private coverage, not zero threats. Do not replace a valid output with a later failed or uncertain run.

## Acceptance before any production use

- Review producer and consumer changes with synthetic inputs; confirm public/wrong-repo, wrong SHA, digest mismatch, stale input and unsafe archives fail closed. Confirm denied source/read access is reported as unavailable, not quiet.
- After owner approval of destination, terms, credentials and test execution, run a synthetic end-to-end connector test first with no provider credentials and no live source calls. Confirm a reader without access cannot obtain the artifact. Next, run one manually authorized off-cycle live check only against allowed sources; validate exact job, archive and per-source status/counts. A green job does not establish that a source worked. Keep sensitive data inside the companion and report only aggregate coverage.
- Confirm the next 07:00 Eastern briefing can read the exact fresh private artifact and retain the original cutoff and email, even when the private path fails. Do not enable any schedule until separately approved. No automatic public fallback for restricted data. The existing ThreatFox-only public path requires its own rights review and cutover decision; this proposal does not approve or change it.

Reference: [GitHub artifact download/access behavior](https://docs.github.com/en/actions/how-tos/manage-workflow-runs/download-workflow-artifacts).
