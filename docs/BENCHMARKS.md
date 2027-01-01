# Benchmarks

What `Explain`, `render.Text` and `render.JSON` cost, measured by the benchmarks in `bench_test.go`
(backlog items 131 and 132). Nothing here is a budget or a threshold: no test or CI job compares against
these figures. If one is ever set, measure first and set it below the measurement (CLAUDE.md §11.3).

The benchmarks run only with `-bench`, so they add nothing to `go test ./...` or to a pull request's checks.
`TestBenchmarkInputsSitOnTheLimits` does run in the ordinary suite. It checks that each limit input below
is accepted, and that one more node or one more level is refused with `ErrNodeLimit` or `ErrDepthLimit`.
So a change to `DefaultMaxNodes` or `DefaultMaxDepth` cannot leave these benchmarks measuring something
smaller than the limit without a test failing.

## How to run

```sh
go test -run '^$' -bench . -benchmem -count=5 .
```

## Inputs

- **Corpus:** every case in `testdata/entries/` that is an authorization entry and that `Explain` accepts,
  with the network, candidate assets and specs its snapshot is rendered with. Envelope cases and refusal
  cases are skipped. On 2027-01-01 that is 36 entries. One iteration explains or renders all 36.
- **`wide_args`:** an address-credentials entry calling an unknown function with 1023 `u32` arguments.
  With the root invocation that is 1024 nodes, exactly `DefaultMaxNodes`.
- **`deep_arg`:** the same entry with one argument nested in vectors down to depth 32, exactly
  `DefaultMaxDepth`, counting the invocation as depth 1.

Both limit inputs call an unknown function, so every argument is rendered raw and every action is opaque.
They are one shape per limit. They do not show that no other shape at the limits costs more.

## Figures

Recorded 2027-01-01 at `main` 8b48da8, linux/amd64, 4 vCPU Intel Xeon @ 2.10GHz, go1.27.5. Each figure is
the median of 5 runs (`-count=5`). Bytes and allocations varied by under 3% between runs, and time by up to
about 15%.

| Benchmark | Time/op | Bytes allocated/op | Allocs/op | Output bytes |
|---|---:|---:|---:|---:|
| `BenchmarkCorpus/explain` (36 entries) | 672 µs | 460,757 | 5,477 | |
| `BenchmarkCorpus/text` (36 entries) | 256 µs | 341,611 | 1,344 | |
| `BenchmarkCorpus/json` (36 entries) | 4.90 ms | 2,661,817 | 17,750 | |
| `BenchmarkExplainAtLimits/wide_args` | 413 µs | 539,566 | 7,215 | |
| `BenchmarkExplainAtLimits/deep_arg` | 8.9 µs | 6,137 | 101 | |
| `BenchmarkRenderAtLimits/wide_args/text` | 179 µs | 202,885 | 1,047 | 38,423 |
| `BenchmarkRenderAtLimits/wide_args/json` | 2.70 ms | 1,180,540 | 13,397 | 119,632 |
| `BenchmarkRenderAtLimits/deep_arg/text` | 1.7 µs | 2,356 | 13 | 743 |
| `BenchmarkRenderAtLimits/deep_arg/json` | 31 µs | 11,906 | 146 | 1,299 |

What the figures show:

- For the same explanation, `render.JSON` takes about 15 to 19 times as long as `render.Text`, and
  allocates about 5 to 8 times as many bytes. `sortedJSON` in `render/json.go` marshals the value,
  decodes it into generic maps to sort the keys, and encodes it again, so each value is processed three
  times.
- At the node limit, `Explain` allocates about 0.5 MB, and the JSON rendering about 1.2 MB for 120 KB of
  output.

The raw output of the run behind this table:

```
BenchmarkExplainAtLimits/wide_args-4         	    2653	    414886 ns/op	  539552 B/op	    7215 allocs/op
BenchmarkExplainAtLimits/wide_args-4         	    2907	    404906 ns/op	  539560 B/op	    7215 allocs/op
BenchmarkExplainAtLimits/wide_args-4         	    3117	    412840 ns/op	  539566 B/op	    7215 allocs/op
BenchmarkExplainAtLimits/wide_args-4         	    2870	    410135 ns/op	  539567 B/op	    7215 allocs/op
BenchmarkExplainAtLimits/wide_args-4         	    2718	    417068 ns/op	  539570 B/op	    7215 allocs/op
BenchmarkExplainAtLimits/deep_arg-4          	  134037	      8988 ns/op	    6137 B/op	     101 allocs/op
BenchmarkExplainAtLimits/deep_arg-4          	  137648	      8902 ns/op	    6137 B/op	     101 allocs/op
BenchmarkExplainAtLimits/deep_arg-4          	  136411	      8775 ns/op	    6137 B/op	     101 allocs/op
BenchmarkExplainAtLimits/deep_arg-4          	  138810	      8841 ns/op	    6137 B/op	     101 allocs/op
BenchmarkExplainAtLimits/deep_arg-4          	  122028	      9147 ns/op	    6137 B/op	     101 allocs/op
BenchmarkRenderAtLimits/wide_args/text-4     	    6806	    184905 ns/op	     38423 out-bytes	  202885 B/op	    1047 allocs/op
BenchmarkRenderAtLimits/wide_args/text-4     	    7819	    179153 ns/op	     38423 out-bytes	  202885 B/op	    1047 allocs/op
BenchmarkRenderAtLimits/wide_args/text-4     	    6829	    165914 ns/op	     38423 out-bytes	  202885 B/op	    1047 allocs/op
BenchmarkRenderAtLimits/wide_args/text-4     	    7286	    165971 ns/op	     38423 out-bytes	  202885 B/op	    1047 allocs/op
BenchmarkRenderAtLimits/wide_args/text-4     	    7119	    179003 ns/op	     38423 out-bytes	  202885 B/op	    1047 allocs/op
BenchmarkRenderAtLimits/wide_args/json-4     	     434	   2795655 ns/op	    119632 out-bytes	 1180540 B/op	   13397 allocs/op
BenchmarkRenderAtLimits/wide_args/json-4     	     428	   2750900 ns/op	    119632 out-bytes	 1191245 B/op	   13399 allocs/op
BenchmarkRenderAtLimits/wide_args/json-4     	     452	   2687601 ns/op	    119632 out-bytes	 1192334 B/op	   13400 allocs/op
BenchmarkRenderAtLimits/wide_args/json-4     	     452	   2636349 ns/op	    119632 out-bytes	 1157905 B/op	   13395 allocs/op
BenchmarkRenderAtLimits/wide_args/json-4     	     436	   2702226 ns/op	    119632 out-bytes	 1172631 B/op	   13397 allocs/op
BenchmarkRenderAtLimits/deep_arg/text-4      	  578248	      1849 ns/op	       743.0 out-bytes	    2356 B/op	      13 allocs/op
BenchmarkRenderAtLimits/deep_arg/text-4      	  745291	      1713 ns/op	       743.0 out-bytes	    2356 B/op	      13 allocs/op
BenchmarkRenderAtLimits/deep_arg/text-4      	  715238	      1723 ns/op	       743.0 out-bytes	    2356 B/op	      13 allocs/op
BenchmarkRenderAtLimits/deep_arg/text-4      	  675328	      1689 ns/op	       743.0 out-bytes	    2356 B/op	      13 allocs/op
BenchmarkRenderAtLimits/deep_arg/text-4      	  674228	      1695 ns/op	       743.0 out-bytes	    2356 B/op	      13 allocs/op
BenchmarkRenderAtLimits/deep_arg/json-4      	   39200	     30645 ns/op	      1299 out-bytes	   11906 B/op	     146 allocs/op
BenchmarkRenderAtLimits/deep_arg/json-4      	   38653	     31414 ns/op	      1299 out-bytes	   11903 B/op	     146 allocs/op
BenchmarkRenderAtLimits/deep_arg/json-4      	   37483	     31243 ns/op	      1299 out-bytes	   11906 B/op	     146 allocs/op
BenchmarkRenderAtLimits/deep_arg/json-4      	   37498	     31719 ns/op	      1299 out-bytes	   11906 B/op	     146 allocs/op
BenchmarkRenderAtLimits/deep_arg/json-4      	   34533	     32994 ns/op	      1299 out-bytes	   11907 B/op	     146 allocs/op
BenchmarkCorpus/explain-4                    	    1845	    620638 ns/op	        36.00 entries	  460755 B/op	    5477 allocs/op
BenchmarkCorpus/explain-4                    	    1987	    627473 ns/op	        36.00 entries	  460758 B/op	    5477 allocs/op
BenchmarkCorpus/explain-4                    	    1699	    672145 ns/op	        36.00 entries	  460757 B/op	    5477 allocs/op
BenchmarkCorpus/explain-4                    	    1834	    683179 ns/op	        36.00 entries	  460766 B/op	    5477 allocs/op
BenchmarkCorpus/explain-4                    	    1724	    710398 ns/op	        36.00 entries	  460754 B/op	    5477 allocs/op
BenchmarkCorpus/text-4                       	    4712	    262795 ns/op	  341611 B/op	    1344 allocs/op
BenchmarkCorpus/text-4                       	    4257	    268135 ns/op	  341611 B/op	    1344 allocs/op
BenchmarkCorpus/text-4                       	    4561	    250632 ns/op	  341611 B/op	    1344 allocs/op
BenchmarkCorpus/text-4                       	    4910	    256015 ns/op	  341611 B/op	    1344 allocs/op
BenchmarkCorpus/text-4                       	    4183	    241386 ns/op	  341611 B/op	    1344 allocs/op
BenchmarkCorpus/json-4                       	     237	   5107613 ns/op	 2662949 B/op	   17751 allocs/op
BenchmarkCorpus/json-4                       	     243	   4902616 ns/op	 2661817 B/op	   17740 allocs/op
BenchmarkCorpus/json-4                       	     255	   4770409 ns/op	 2656108 B/op	   17745 allocs/op
BenchmarkCorpus/json-4                       	     252	   4821017 ns/op	 2661871 B/op	   17757 allocs/op
BenchmarkCorpus/json-4                       	     243	   4960460 ns/op	 2658648 B/op	   17750 allocs/op
```
