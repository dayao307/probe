package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/dayao307/probe/ctl/ioc"
)

func main() {
	formatFlag := flag.String("format", "auto", "input format: auto, stix, json, csv")
	outSnapshot := flag.String("out", "", "output PIOC binary snapshot path")
	outMeta := flag.String("meta-out", "", "optional output metadata JSONL path")
	defaultSource := flag.String("source", "", "default source name when omitted in input")
	defaultConf := flag.Uint("confidence", 50, "default confidence (0..100)")
	defaultThreat := flag.String("threat-type", "", "default threat type when omitted")
	flag.Parse()

	if flag.NArg() == 0 {
		fmt.Fprintln(os.Stderr, "usage: probe-ioc-import [flags] <input-file> [input-file...]")
		os.Exit(2)
	}
	if *defaultConf > 100 {
		fmt.Fprintln(os.Stderr, "confidence must be in 0..100")
		os.Exit(2)
	}

	store := ioc.NewStore()
	opts := ioc.ImportOptions{
		DefaultSource:     *defaultSource,
		DefaultConfidence: uint8(*defaultConf),
		DefaultThreatType: *defaultThreat,
	}

	var totalStats ioc.ImportStats
	for _, path := range flag.Args() {
		st, err := store.ImportFile(path, ioc.Format(*formatFlag), opts)
		if err != nil {
			fmt.Fprintf(os.Stderr, "import %s: %v\n", path, err)
			os.Exit(1)
		}
		totalStats.Total += st.Total
		totalStats.Imported += st.Imported
		totalStats.Deduplicated += st.Deduplicated
		totalStats.Skipped += st.Skipped
		totalStats.Invalid += st.Invalid
	}

	if *outSnapshot != "" {
		f, err := os.Create(*outSnapshot)
		if err != nil {
			fmt.Fprintf(os.Stderr, "create snapshot %s: %v\n", *outSnapshot, err)
			os.Exit(1)
		}
		hdr, werr := store.WriteSnapshot(f)
		cerr := f.Close()
		if werr != nil {
			fmt.Fprintf(os.Stderr, "write snapshot: %v\n", werr)
			os.Exit(1)
		}
		if cerr != nil {
			fmt.Fprintf(os.Stderr, "close snapshot: %v\n", cerr)
			os.Exit(1)
		}
		fmt.Printf("snapshot=%s records=%d payload_bytes=%d crc32=0x%08x\n",
			*outSnapshot, hdr.RecordCount, hdr.PayloadBytes, hdr.CRC32)
	}

	if *outMeta != "" {
		mf, err := os.Create(*outMeta)
		if err != nil {
			fmt.Fprintf(os.Stderr, "create metadata %s: %v\n", *outMeta, err)
			os.Exit(1)
		}
		werr := store.WriteMetadataJSONL(mf)
		cerr := mf.Close()
		if werr != nil {
			fmt.Fprintf(os.Stderr, "write metadata: %v\n", werr)
			os.Exit(1)
		}
		if cerr != nil {
			fmt.Fprintf(os.Stderr, "close metadata: %v\n", cerr)
			os.Exit(1)
		}
	}

	fmt.Printf("total=%d imported=%d deduplicated=%d skipped=%d invalid=%d unique=%d\n",
		totalStats.Total, totalStats.Imported, totalStats.Deduplicated,
		totalStats.Skipped, totalStats.Invalid, store.Len())
}
