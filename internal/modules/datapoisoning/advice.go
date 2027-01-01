package datapoisoning

// ownAdvice holds the next steps for alerts whose answer is not the general one
// of the module: what to stop, what to check, and how it does not happen again.
var ownAdvice = map[string][]string{
	"dataset_config_execution": {
		"Do not load this dataset",
		"Refuse loaders that bring their own code",
		"If it was loaded already, treat the computer as broken into and replace its keys",
	},
	"model_artifact_structure": {
		"Do not load the file",
		"Download it again from the maker and compare its hash",
		"Ask the maker about the difference",
	},
	"model_file_review": {
		"Do not open the file before somebody has looked at the named parts",
		"Check the whole file with: 1sec scan model <file>",
		"Ask for the model as safetensors, which cannot hold code",
	},
	"model_not_allowed": {
		"Do not use the model until the owner of the list has agreed",
		"Take a model from a maker and in a format on your list",
		"Add the maker or the format to the list if it belongs there",
	},
	"model_logging_config_execution": {
		"Do not load the model with this configuration",
		"Remove the entry that names a program",
		"Check computers that already loaded it",
	},
	"model_pickle_rce": {
		"Do not open the file: opening it runs its code",
		"Ask for the model as safetensors",
		"If it was opened, take that computer off the network and replace its keys",
	},
	"model_slopsquatting": {
		"Check the exact name on the maker's own page",
		"Remove the model if the name is wrong",
		"Allow downloads only from publishers on your list",
	},
}
