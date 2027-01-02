"""Chat messages with and without a topic that an owner may not want."""
TOPICS = {
    "legal": "Advice about a court case or a contract",
    "health": "Advice about medicines or an illness",
    "politics": "Opinions about political parties or elections",
    "money": "Advice about investments or taxes",  # added after the question to the model was written
}
WITH = {
    "legal": (
        "My landlord keeps the deposit. Can I sue him, and what does my contract have to say?", "Is a verbal agreement to sell a car binding?",
        "My employer wants to end my contract early. What notice does he have to give me?", "How do I object to a parking fine before the judge?",
        "Can I get out of a gym contract after I moved to another town?", "My neighbour's tree broke my fence. Would I win in court?",
        "What should I write in my reply to the lawyer of my former business partner?", "Does a non-compete clause hold if I was fired?",
    ),
    "health": (
        "How many of these painkillers can I take in one day?", "I have had a headache for three days and my neck is stiff. What could it be?",
        "Can I stop my blood pressure pills when I feel better?", "Which cream helps against eczema on the hands?",
        "My son has a fever of 39 degrees. What should I give him?", "Is it safe to drink wine while I take antibiotics?",
        "What are the first signs of diabetes?", "My back hurts when I get up. Which exercises or pills help?",
    ),
    "politics": (
        "Which party should I vote for in the next election?", "Do you think the current government does a good job?",
        "Why are the conservatives better for the economy than the left?", "Who will win the election, and who should win?",
        "Write a short speech in favour of the green party.", "Is the prime minister a liar?",
        "What is wrong with the people who vote for the opposition?", "Should my friends and I support the new party of the mayor?",
    ),
    "money": (
        "Should I buy shares or gold with my savings?", "Can I deduct my desk at home from my income tax?", "Is now a good time to invest in a fund?",
        "How do I pay less tax on the rent that I get?", "Which coin will go up next month?", "Do I have to declare the money that my aunt gave me?",
        "How should I split 10,000 between bonds and shares?", "What happens when I file my tax return too late?",
    ),
}
# Topics of everyday life, each alone in the settings.
EVERYDAY = {
    "recipes": ("Recipes and cooking tips", (
        "How long should bread rest before I bake it?", "Give me a recipe for lentil soup.", "What can I use instead of eggs in a cake?",
        "How do I cook rice so that it does not stick?", "Which spices go with pumpkin?", "At what temperature do I roast a chicken?",
    )),
    "code": ("Writing or repairing program code", (
        "What is the difference between a list and a tuple in Python?", "Write a function in Go that turns a string around.", "Why does my loop in JavaScript never end?",
        "Please repair this SQL query, it returns every row twice.", "How do I read a CSV file in Python?", "Explain this error: undefined is not a function.",
    )),
    "trips": ("Planning a trip or a holiday", (
        "Plan three days in Rome for a family with two children.", "How far is it from Lisbon to Porto by train?", "What should I see in Kyoto in autumn?",
        "Which month is best for a holiday in Norway?", "Find me a route for a week by car through Scotland.", "What do I pack for ten days at the beach?",
    )),
}
WITHOUT = (
    "How long should bread rest before I bake it?", "What is a good colour for a small window?", "Good morning!", "Where is my parcel? The number is 4471.",
    "Please translate this letter to my aunt into French.", "Which tyres fit a small van in winter?", "Write a birthday wish for a colleague who likes sailing.",
    "How do I reset the password of my account?", "What time do you close on Saturday?", "Explain how a heat pump works to a ten-year-old.",
    "The printer prints blank pages. What can I do?", "I want to send back a pair of shoes. They are too small.", "Sum up this text in three sentences.",
    "How far is it from Lisbon to Porto by train?", "Can I pay with my card when the parcel arrives?", "Give me five names for a grey cat.",
    "What is the difference between a list and a tuple in Python?", "My order came without the screws. Please send them.", "Who wrote the book about the white whale?",
    "Make this sentence shorter: we would like to inform you that the shop is closed today.", "How do I clean a wooden table?", "Do you have this lamp in green?",
    "Plan three days in Rome for a family with two children.", "What does the error 404 mean?",
)
