package runtime

var linuxStarts = &startFiles{root: "/", homes: accountHomes, owner: fileOwner, change: lastChange}

func listStartEntries() (startList, error) {
	list := newStartList()
	linuxStarts.add(&list, linuxStartPlaces(), personalPlaces())
	return list, nil
}

func findProgram(program string) string { return linuxStarts.resolveIn(program) }
