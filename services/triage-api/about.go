package main

import "net/http"

// nvdNotice is the attribution the NVD Terms of Use ask services to display within the application.
const nvdNotice = "This product uses the NVD API but is not endorsed or certified by the NVD."

var aboutNotices = []string{
	nvdNotice,
	"Exploitation labels come from CISA's Known Exploited Vulnerabilities catalog (CC0 1.0). Use of that data does not imply CISA or DHS endorsement.",
	"EPSS scores from FIRST (https://www.first.org/epss) are used for comparison. None of NVD, CISA, DHS or FIRST endorses this project.",
}

func aboutHandler(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"service": "triage-api", "notices": aboutNotices})
}
