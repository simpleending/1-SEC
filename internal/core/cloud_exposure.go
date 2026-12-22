package core

type ExposureCounts struct {
	Enrolled    int `json:"enrolled"`
	Fresh       int `json:"fresh"`
	Partial     int `json:"partial"`
	Stale       int `json:"stale"`
	NotReported int `json:"notReported"`
	Affected    int `json:"affected"`
	Open        int `json:"open"`
}
