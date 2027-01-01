package main

func folderScanHelp(printHelp func(string, ...any) (int, error), bold func(string) string) {
	option := func(name, text string) { printHelp("  %-28s  %s\n", name, text) }
	printHelp("Scan a project folder, a lock file or an SBOM (no server, nothing is run):\n")
	printHelp("  1sec scan project <folder> [--update] [--fail-on high] [--format table|json|sarif]\n")
	printHelp("  Lists known weaknesses and hostile packages, and weak places in GitHub build files.\n")
	option("--update", "Fetch the advisory data that the project needs first. Otherwise nothing is fetched")
	option("--fail-on <level>", "critical, high (default), medium, low or never")
	option("--allow-unchecked", "Exit 0 although something was not checked")
	option("--ignore-dev", "Packages only for development do not fail the scan")
	option("--exclude <path>", "Leave out a folder or file; can be repeated")
	option("--max-data-days <n>", "Older data counts as not checked (default: 7)")
	option("--data-dir <folder>", "Folder of the fetched data")
	option("--trusted-action-owners <a,b>", "GitHub owners whose actions may be named by tag or branch")
	option("--format <fmt>", "table, json or sarif. --json is the same as --format json")
	option("--output <file>", "Write the result to a file")
	printHelp("  Exit codes: 0 nothing at that level, 1 it did not run, 2 found, 3 a part was not checked.\n\n")
}

func exposureUpdateHelp(printHelp func(string, ...any) (int, error)) {
	printHelp("Fetch public advisory data for 1sec scan. Nothing is fetched unless you ask.\n")
	printHelp("  1sec exposure update --project <folder>   or   --ecosystem npm,PyPI\n")
	printHelp("  Whole files come from OSV and CISA, so no package name leaves this computer.\n")
	printHelp("  --no-kev leaves out the CISA list. --epss adds the EPSS scores of FIRST.\n")
	printHelp("  --import npm=all.zip reads a file you fetched yourself. --data-dir <folder>\n")
	printHelp("  --show lists the data that is there and its age.\n\n")
}
