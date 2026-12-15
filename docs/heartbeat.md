# Heartbeat costs

Agent figures are from Go 1.26.5, the toolchain `agent/go.mod` pins and
CI and the release build use (`GOTOOLCHAIN=go1.26.5`).

**The agent's heartbeat answer.** The agent read the console's answer
whole (`io.ReadAll` over the 8 MiB limit) and then decoded it.
`TestHeartbeatAnswerAllocation` (`agent/internal/api/answer_test.go`)
reads and decodes a 6 MiB answer (6,291,455 bytes) with 16 decoy files
of 256 KiB. It asserts on bytes allocated (the `TotalAlloc` delta, the
same run to run); the live high-water beside it is sampled with the
collector at `GOGC=1` and only logged (one sampled run; varies):

| path | read allocates | read and decode allocate | live high-water at `GOGC=1` |
|---|---|---|---|
| `io.ReadAll`, then `json.Unmarshal` (before) | 14,966,600 B | 21,309,776 B | 14.98 MB (2.38× the answer) |
| `json.NewDecoder` over the body | (one step) | 23,118,720 B | 14.73 MB (2.34×) |
| `readAnswer`, length declared (after) | 6,291,504 B | 12,634,680 B | 12.63 MB (2.01×) |
| `readAnswer`, length not declared (after) | 12,590,464 B | 18,933,640 B | 13.57 MB (2.16×) |

The test holds the declared read to the answer's bytes, one more and a
page (4 KiB), the undeclared read to twice the answer's bytes and one
64 KiB piece, and both reads, and both reads with the decode, below
`io.ReadAll`'s. The agent runs at the default `GOGC=100`, where the
process's heap grows with what is allocated rather than with what is
live at one instant: the allocation columns are the ones that carry over
to it, the high-water column is the floor a collection could reach.

A `json.Decoder` was the plan; it was not taken. `encoding/json` (v1)
reads the whole value into a buffer it grows by doubling before it
decodes any of it, so the raw answer is held either way: with Go 1.26.5
it holds a little less live than the old path and allocates more (with
Go 1.27.4 it held more, 15.72 MB).

Streaming the value needs
`encoding/json/v2`'s `jsontext` (behind `GOEXPERIMENT=jsonv2`) or a
parser of our own; neither was taken. With `json.Unmarshal` the floor is
the answer's bytes beside what is decoded from them: `readAnswer`
(`agent/internal/api/client.go`) reaches it when the answer declares its
length (one buffer of that length), and comes within 8 % of it when it
does not (64 KiB pieces joined once, where `io.ReadAll`'s pieces grow by
half each time and the last may be mostly empty).

Behind the Caddy of
`deploy/` the answer is gzip-encoded and declares no length. The bytes
read and the errors are `io.ReadAll`'s
(`TestReadAnswerReadsWhatReadAllRead`), and the decoding is unchanged:
an answer of exactly the limit is applied, one byte over is refused as
before, and trailing bytes or an answer cut partway are refused with
nothing applied (`TestHeartbeatReadsUpToTheLimitAndNoMore`).

**The SSH shell's pipes and base64.** A pipeline now passes its stages'
output through two buffers used in turn (a stage writes to the one whose
reader has ended), each starting with room for its first stage's input
and grown by doubling to at most 64 KiB, where every stage had a buffer
of its own grown by `append`.

`base64` decodes the input where it is
(the decoder passes over line breaks itself; a copy only when `-i` drops
something) and encodes 57 bytes into one 77-byte line at a time, where
it copied the input to decode and built the whole encoding before
cutting it.

The output is byte for byte what it was
(`TestShellBase64PrintsAsBefore`: lengths around the 57-byte and
76-column boundaries, padding, garbage with and without `-i`, CR LF, an
error partway). `BenchmarkShellBase64Chain` (`-benchmem`, five runs,
medians; `cat` of ten `/proc/cpuinfo` through 14 stages):

| | before | after |
|---|---|---|
| encode (`base64`, 14 stages) | 7,201,175 B/op, 16,792 allocs/op, 2.29 ms | 602,827 B/op, 866 allocs/op, 0.87 ms |
| round trip (`base64` then `base64 -d`, 7 times) | 4,724,733 B/op, 6,614 allocs/op, 1.64 ms | 1,025,304 B/op, 938 allocs/op, 0.79 ms |

`TestShellBase64ChainAllocatesLittle` holds both lines under 2 MiB of
allocation in a session (7.3 and 4.8 MB before, measured with Go 1.27.4;
0.68 and 1.09 MB after).

**Decoy file hashes on the API.** The hashes of the decoy files
(`decoyHashes`, `apps/api/src/decoy-files.ts`) are kept in memory, so
after a start the first listing and the first heartbeats read every
served token file's content between them.

A background job on the
worker's ticks (`DecoyHashWarmUp`, scheduled in `server.ts`) now lists
the tokens agents' sensors name as decoy files once, then measures up to
50 a tick, stopping once about 4 MiB of file has been read, decoded and
hashed in that tick (at least one token), until each has had its turn,
and never runs again in that process; a token it has not reached is
measured on demand, as before.

Without the byte bound a tick could read
50 files at the 256 KiB limit, 12.5 MiB, on the API's one thread.
`apps/api/src/decoy-cost.test.ts` checks that after a start and three
passes over 120 such tokens, a listing and a heartbeat from an agent that
holds its files read no file's content, that a pass over 20 files of
240 KiB stops at the 18th and takes the other two at the next, and that a
warm-up that cannot list the tokens logs once and is done.

Listing the
tokens took 28 ms
cold and 0.7 ms warm on the full estate (5,000 sensors, none naming a
decoy file).

**Heartbeats, full estate** (`--suite heartbeat`, 1,000 agents every
60 s for 120 s; before: the build of `020de60`):

| | before | after |
|---|---|---|
| beats, all `200` | 2,000 | 2,000 |
| p50 / p95 / p99 | 4.1 / 5.5 / 7.4 ms | 4.1 / 5.9 / 7.2 ms |
| API CPU | 5.8 % | 5.9 % |
| API RSS at the end | 275 MiB | 280 MiB |

The same within the spread: the estate holds no token files and its
sensors name no decoy file (`scripts/bench/README.md`), so the suite does
not exercise the warm-up, and the agent's side is not in it (the harness
sends the heartbeats itself).
