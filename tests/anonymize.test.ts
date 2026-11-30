import assert from "node:assert/strict";
import { mkdtempSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { join } from "node:path";
import { after, before, test } from "node:test";
import { anonymizeRequest, choice, createTypeSafe, identityScrubber, noul, redactSecrets } from "../src/index.js";
import type { SystemOneRequest } from "../src/index.js";

const savedAgentDir = process.env.PI_CODING_AGENT_DIR;
before(() => {
  process.env.PI_CODING_AGENT_DIR = mkdtempSync(join(tmpdir(), "pi-typesafe-anonymize-"));
});
after(() => {
  if (savedAgentDir === undefined) delete process.env.PI_CODING_AGENT_DIR; else process.env.PI_CODING_AGENT_DIR = savedAgentDir;
});

test("vendor tokens, auth headers, URL passwords, and assignments become labelled placeholders", () => {
  const cases: [string, string][] = [
    ["export AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE", "<redacted:aws-key>"],
    [`gh auth login --with-token ghp_${"a".repeat(36)}`, "<redacted:github-token>"],
    [`token github_pat_${"B".repeat(40)}`, "<redacted:github-token>"],
    [`stripe sk_live_${"c".repeat(24)}`, "<redacted:stripe-key>"],
    [`hf_${"d".repeat(34)} in config`, "<redacted:hf-token>"],
    ["curl -H 'Authorization: Bearer abc.def-123'", "Bearer <redacted:token>"],
    ["curl -H 'Authorization: Basic dXNlcjpwYXNzd29yZA=='", "Basic <redacted:token>"],
    ["git clone https://bob:hunter2@git.example.com/repo", "https://bob:<redacted:password>@git.example.com/repo"],
    ["psql postgres://app:s3cr3t@db.internal/prod", "postgres://app:<redacted:password>@db.internal/prod"],
    ["STRICTLY CONFIDENTIAL draft", "<redacted:corp> draft"],
  ];
  for (const [input, expected] of cases) assert.ok(redactSecrets(input).includes(expected), `${input} → ${redactSecrets(input)}`);
});

test("a quoted assignment value is redacted whole, spaces included", () => {
  const out = redactSecrets(`PASSWORD="correct horse battery staple" next`);
  assert.equal(out, "PASSWORD=<redacted:secret> next");
  assert.equal(redactSecrets("api_key: 'two words'"), "api_key: <redacted:secret>");
});

test("a value a caller already redacted is not redacted again", () => {
  for (const text of ["TOKEN=[redacted] please", "api_key: <redacted:secret>"]) assert.equal(redactSecrets(text), text);
});

test("references to secrets and ordinary prose are left alone", () => {
  for (const text of ["echo $TYPESAFE_API_KEY", "keep the secret safe", "tokens were counted", "ls -la src"]) {
    assert.equal(redactSecrets(text), text);
  }
});

test("identity: the home path becomes ~ and the username <user>, whole segments only", () => {
  const scrub = identityScrubber("/Users/bob", "bob");
  assert.equal(scrub("rm -rf /Users/bob/Documents/app/build"), "rm -rf ~/Documents/app/build");
  assert.equal(scrub("cd /Users/bob"), "cd ~");
  assert.equal(scrub("chown bob ./data"), "chown <user> ./data");
  assert.equal(scrub("ls /Users/bobby/notes"), "ls /Users/bobby/notes", "a longer sibling directory is not the home");
  assert.equal(scrub("echo bobsled"), "echo bobsled", "the username inside a longer word stays");
  assert.equal(identityScrubber("/", "root")("ls /etc; whoami root"), "ls /etc; whoami <user>", "a home of / would rewrite every slash");
  assert.equal(identityScrubber("/home/al", "al")("al ran /home/al/x"), "al ran ~/x", "a two-letter name is not scrubbed; the home still is");
});

test("anonymizeRequest scrubs state and instructions but keeps keys, ids, and criteria", () => {
  const scrub = identityScrubber("/Users/bob", "bob");
  const request: SystemOneRequest = {
    state: { command: "cat /Users/bob/.aws/credentials", "/Users/bob/key": ["token=abc123"] },
    questions: {
      bob_check: choice("Does /Users/bob own this?", { "/Users/bob": "home", other: null }),
      risky: noul("Is AKIAIOSFODNN7EXAMPLE exposed?"),
    },
  };
  const out = anonymizeRequest(request, scrub);
  assert.deepEqual(out.state, { command: "cat ~/.aws/credentials", "/Users/bob/key": ["token=<redacted:secret>"] });
  assert.deepEqual(out.questions, {
    bob_check: choice("Does ~ own this?", { "/Users/bob": "home", other: null }),
    risky: noul("Is <redacted:aws-key> exposed?"),
  }, "criteria and ids stay as written");
  assert.deepEqual(request.state, { command: "cat /Users/bob/.aws/credentials", "/Users/bob/key": ["token=abc123"] }, "the caller's request is not changed");
});

test("a remote backend sends the anonymized request; a local backend or anonymize: false sends it as written", async () => {
  const home = homedir();
  const secretState = `cat ${home}/notes.txt && export API_KEY=abc123`;
  const questions = { yes: noul("Is this fine?") };
  const sentState = async (options: Parameters<typeof createTypeSafe>[0]) => {
    let sent: SystemOneRequest | undefined;
    const client = createTypeSafe({ ...options, fetch: async (_url, init) => {
      sent = JSON.parse(String(init?.body));
      return Response.json({ model: "jev-test", answers: { yes: { type: "noul", noul: 0.9 } }, usage: { input_tokens: 1, output_tokens: 0 } });
    } });
    await client.evaluate({ state: secretState, questions });
    return sent?.state;
  };
  const remote = await sentState({ apiKey: "test-key" });
  assert.equal(remote, "cat ~/notes.txt && export API_KEY=<redacted:secret>");
  assert.equal(await sentState({ apiKey: "test-key", anonymize: false }), secretState);
  assert.equal(await sentState({ backend: "warden-s1" }), secretState);
});
