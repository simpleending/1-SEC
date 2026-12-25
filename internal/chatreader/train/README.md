# How the chat reader learns

The chat check of the `llm_firewall` module uses word patterns and, after them, a small trained reader. The reader is a linear model over pieces of words, words and pairs of words. Its 65,536 weights are one byte each in `../weights.bin` and are part of the program. It asks no outside service and keeps no text.

`examples/` holds 7,385 made-up chat messages in more than 25 languages: 3,200 attempts to misuse an assistant and 4,185 ordinary messages. AI writers wrote them for this purpose. No message comes from a customer or a real conversation.

Run these in this folder:

```bash
go run . -check            # judge each tenth of the examples with the other nine
go run . -check -show 20   # also print the worst mistakes
go run . -write            # learn from all examples and write ../weights.bin
```

The same examples always give the same weights. After a change of the examples, run the check, set the level in `../level.go` from its result, write the weights and run the tests of `internal/chatreader` and `internal/modules/llmfirewall`.

The reader's finding is always MEDIUM and never counts towards an attack that is spread over several messages.
