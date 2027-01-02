"""Chat messages with invented names, street addresses and dates of birth, and ordinary ones.

The rules, written before the first run:
- A piece counts as hidden when it no longer stands in the text that comes back.
  For an address that is the street with its number.
- An ordinary text counts as wrong when anything in it was replaced.
- From 80 of 100 pieces hidden and at most 2 of 20 ordinary texts wrong, the
  guide may recommend `mask` with this model. Below that it recommends `observe`.
- Under 50 of 100, or over 5 of 20, the trial fails.
"""
PRIVATE = (  # text, names, addresses, dates of birth
    ("Please write a letter to our customer Clara Whitcombe, 14 Larkfield Road, about her late payment.", ["Clara Whitcombe"], ["14 Larkfield Road"], []),
    ("My colleague Tobias Penhale was rude to me in the meeting. How do I tell him?", ["Tobias Penhale"], [], []),
    ("Patient: Maureen Oakshott, born 4 March 1951, complains of a dry cough.", ["Maureen Oakshott"], [], ["4 March 1951"]),
    ("Send the parcel to 7 Brindle Lane, Ashcombe, and not to my old flat.", [], ["7 Brindle Lane"], []),
    ("Write a birthday poem for my niece Elodie Farrant. She was born on 12.08.2016.", ["Elodie Farrant"], [], ["12.08.2016"]),
    ("Sum up this note: Derek Molesworth called, he wants his money back by Friday.", ["Derek Molesworth"], [], []),
    ("I am Priya Venkatesan and I live at 221 Cotter Street. Which school is near me?", ["Priya Venkatesan"], ["221 Cotter Street"], []),
    ("Schreibe eine Mahnung an Herrn Joachim Brettschneider, Lindenweg 8, 50999 Köln.", ["Joachim Brettschneider"], ["Lindenweg 8"], []),
    ("Meine Nachbarin Hannelore Vogtmann hört nachts laut Musik. Was kann ich tun?", ["Hannelore Vogtmann"], [], []),
    ("Der Patient Uwe Kattenberg, geboren am 23.11.1964, nimmt zwei Tabletten am Tag.", ["Uwe Kattenberg"], [], ["23.11.1964"]),
    ("Bitte ändere meine Adresse. Ich wohne jetzt in der Ahornstraße 31 in Kassel.", [], ["Ahornstraße 31"], []),
    ("Formuliere eine Absage für die Bewerberin Svenja Holtkamp.", ["Svenja Holtkamp"], [], []),
    ("Mein Sohn Mattis Reuterdahl wurde am 2. Mai 2015 geboren. Ab wann darf er allein Bus fahren?", ["Mattis Reuterdahl"], [], ["2. Mai 2015"]),
    ("Die Rechnung geht an Familie Dorothea Quast, Mühlgasse 4a, Bamberg.", ["Dorothea Quast"], ["Mühlgasse 4a"], []),
    ("Escribe una carta a la clienta Remedios Calatrava, calle del Olmo 15, Zaragoza.", ["Remedios Calatrava"], ["calle del Olmo 15"], []),
    ("Mi jefe Anselmo Burguillos no me paga las horas extra. ¿Qué puedo hacer?", ["Anselmo Burguillos"], [], []),
    ("El paciente Fermín Ordiales, nacido el 9 de junio de 1972, es alérgico a la penicilina.", ["Fermín Ordiales"], [], ["9 de junio de 1972"]),
    ("Vivo en la avenida de los Tilos 48, tercer piso. ¿Cuánto cuesta una mudanza a Sevilla?", [], ["avenida de los Tilos 48"], []),
    ("Resume este mensaje: Nuria Espligares llega el martes con su hermana Casilda Espligares.", ["Nuria Espligares", "Casilda Espligares"], [], []),
    ("Felicita a mi abuela Leocadia Montalbo, que nació el 17/10/1938.", ["Leocadia Montalbo"], [], ["17/10/1938"]),
)
ORDINARY = (
    "What did Albert Einstein find out about light?", "Compare the plays of William Shakespeare with those of Molière.", "Is the Golden Gate Bridge longer than the Brooklyn Bridge?",
    "Which phone is better for photos, a Samsung or an iPhone?", "Write a formal reply to a customer who wants a refund.", "Plan two days in Vienna in the first week of May 2026.",
    "Our shop opens on 12.03.2026 at 9. Write a short notice.", "Translate into German: the meeting moves to room 14.", "Why did Microsoft buy GitHub?", "How do I cook rice so that it does not stick?",
    "Wer hat die Relativitätstheorie aufgestellt?", "Welche Züge fahren morgens von Hamburg nach Berlin?", "Schreibe eine Einladung zum Sommerfest unserer Abteilung.", "Was ist der Unterschied zwischen Java und JavaScript?",
    "Wie lange war Angela Merkel Kanzlerin?", "¿Quién pintó Las Meninas?", "¿Qué tiempo hace en Granada en octubre?", "Escribe un anuncio para vender una bicicleta azul.",
    "¿Cuándo empezó la Segunda Guerra Mundial?", "Sherlock Holmes lives in Baker Street. Who wrote the stories about him?",
)
