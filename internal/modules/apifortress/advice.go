package apifortress

// ownAdvice holds the next steps for alerts whose answer is not the general one
// of the module: what to stop, what to check, and how it does not happen again.
var ownAdvice = map[string][]string{
	"sign_in_page_copied": {
		"Open the page only on a separate computer, take a picture of it, and report it to its hosting company, its registrar and the browser makers",
		"Find out who visited it in your web log, and change the passwords and end the sessions of these people",
		"Warn your people, and refuse the site in your mail filter and name server",
		"If the site is your own, add it to hosts under sign_in_page",
	},
	"code_guessing": {
		"Lock the code and end the sessions of the account",
		"Check whether one of the tries worked, and from where",
		"Allow a few tries for each account, whatever address they come from",
	},
	"webhook_signature_ignored": {
		"Refuse every message whose signature does not check out",
		"Ask the sender's service whether what the message said really happened",
		"Undo what the message caused, such as an order marked as paid",
	},
	"aspnet_pagemethod_bypass": {
		"Require a sign-in in the page method itself, not only for the page",
		"Check which data the call returned",
		"Close page methods that nobody uses",
	},
	"auth_bypass_stateful": {
		"Check on the server that each step was reached in order",
		"End the session and look at what it did after this request",
		"Never keep the state of a sign-in on the client alone",
	},
	"card_testing": {
		"Ask for a captcha or an extra check after a few refused cards",
		"Tell the payment provider, so that it can block the cards",
		"Refund small test payments that went through",
	},
	"graphql_dangerous_mutation": {
		"Check who sent it and whether this role may do it",
		"Undo the change if nobody can explain it",
		"Check rights in the resolver of every mutation",
	},
	"graphql_schema_probe": {
		"Turn off schema questions in production",
		"Turn off suggestions for wrong field names",
		"Watch what this sender asks next",
	},
	"grpc_auth_bypass": {
		"Check the sign-in in an interceptor that covers every method",
		"Look at the answers this caller got",
		"Do not offer reflection in production",
	},
	"grpc_bfla": {
		"Check the role inside the method",
		"Look for other methods that this caller reached",
		"Keep methods for administrators in a service of their own",
	},
	"jwt_empty_signature": {
		"Refuse tokens without a signature",
		"Update the token library",
		"End sessions that began with such a token",
	},
	"jwt_key_injection": {
		"Ignore keys and key addresses that come inside the token",
		"Use only keys from your own list",
		"End sessions that began with such a token",
	},
	"jwt_no_expiry": {
		"Give every token an end, best within an hour",
		"Refuse tokens without one",
		"Replace the ones already in use",
	},
	"known_auth_bypass": {
		"Install the security update of this product",
		"Check the log for requests with the same trick that were accepted",
		"If one was, treat the server as broken into: replace its keys and look for new files",
	},
	"known_exploit": {
		"Install the security update of this product today, or take it off the internet",
		"Look for new files, accounts and scheduled jobs since the first such request",
		"Replace the keys and passwords this server can read",
	},
	"mailbox_secret_search": {
		"Ask the person whether they searched for this",
		"End all sessions and app consents of the account",
		"Replace every password that was sent by mail",
	},
	"flow_limit": {
		"Look at what this person or address did with the step, such as the accounts that were made",
		"Set the same limit in the application, and ask for a captcha above it",
		"Raise the limit if an office or a mobile network stands behind the address",
	},
	"flow_skipped": {
		"Check on the server that the earlier step is done before this one is accepted",
		"Look at the order or account that came out of it",
		"Raise window_minutes if people take longer between the steps",
	},
	"undeclared_answer_field": {
		"Name the fields of an answer in the code, and never send a whole record",
		"Add the field to the OpenAPI file if it is meant to be there",
		"Look in the log for who read this route",
	},
	"open_route": {
		"Add the sign-in check to this route, best in one place for all routes",
		"Look in the log for who used it before, and what was given out",
		"If the route is meant to be public, write security: [] for it in the OpenAPI file",
	},
	"token_reuse_post_logout": {
		"Keep a list of ended tokens until they expire",
		"Ask the person whether they are still signed in elsewhere",
		"Make access tokens short",
	},
	"webhook_binary_drop": {
		"Do not save or run what a webhook sends",
		"Check where the body was written",
		"Accept only the content type you expect",
	},
	"webhook_infra_abuse": {
		"Block this address for programs that do not need it",
		"Find the program that sent the data and what it sent",
		"Replace keys that were in it",
	},
	"webhook_payload_smuggling": {
		"Refuse requests whose length or type is unclear",
		"Compare how the proxy and the application read this request",
		"Check the signature of every webhook",
	},
}
