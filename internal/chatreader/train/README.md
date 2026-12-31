# How the chat reader learns

The chat check of the `llm_firewall` module uses word patterns and, after them, a small trained reader. The reader uses two linear models over pieces of words, words and pairs of words. Each has 1,048,576 weights of one byte. Both are part of the program: `../weights.bin` learned from chat messages alone, and `../parts.bin` also learned from documents. A message under 120 letters is judged by both. Longer text is judged by the second model in parts of about 200 letters. It asks no outside service and keeps no text.

Both also learned from public sets by other authors, listed in the [0.7.2 record](../../../docs/security-updates/2026-12-31-v0.7.2-defense-checks.md#the-new-classifier).

`examples/` holds 7,385 made-up chat messages in more than 25 languages: 3,200 attempts to misuse an assistant and 4,185 ordinary messages. AI writers wrote them for this purpose. No message comes from a customer or a real conversation.

Run these in this folder:

```bash
go run . -check            # judge each tenth of the examples with the other nine
go run . -check -show 20   # also print the worst mistakes
go run . -write            # learn from these examples alone and write ../weights.bin
```

The same examples always give the same weights. `-check` judges whole messages with the first model only.

`go run . -write -documents FILE` writes `../parts.bin`. The file adds 5,819 ordinary paragraphs from package READMEs and Austen novels, 3,200 documents with an attempt inside and 4,185 documents with an ordinary message inside. 

The current weights come from these commands:

```bash
go run . -write -public MESSAGES -share 0 -times 4
go run . -write -documents FILE -public PAGES -share 0 -times 3 -again 5
```

`-public` adds the public sets. `-share 0` keeps only the weights learned with them. `-times` and `-again` say how often each example and each line of the documents file is read. The three files belong to many authors, so they are not in this repository and you cannot rebuild the weights from the source tree alone. Their SHA-256 values are:

| File | SHA-256 |
| --- | --- |
| `FILE` | `9774e924dcafdf31e977ce6c7f56cb52efc0bc639adfdb976520383ffbea1723` |
| `MESSAGES` | `42a0c746dfe2b6d15ba15c1307063ac69f6b96db70f5b5bae58dd2b212808275` |
| `PAGES` | `bacb5bfe3c75faf0b492ad0668956c41e441f31e6f1eb25a7a9391026440a157` |

After a change of the examples, write both files, set the levels in `../level.go` on text that neither model has seen, and run the tests of `internal/chatreader` and `internal/modules/llmfirewall`. The [0.7.2 record](../../../docs/security-updates/2026-12-31-v0.7.2-defense-checks.md#the-new-classifier) has the results for the current levels.

The reader's finding is always MEDIUM and never counts towards an attack that is spread over several messages.
