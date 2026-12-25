# Text from strangers

The question: where does something a visitor typed end up in a place that acts on it? Follow it from the
request to that place. Everything from outside counts: forms, addresses, headers, cookies, uploaded files, webhook
bodies, and answers from an AI model.

| Where it ends up | What to look for | What makes it fine |
|---|---|---|
| A database query | Text glued into SQL with `+`, a template or an f-string; `queryRawUnsafe`; a column or sort name from the request; whole objects passed to a document database | Parameters for values, a fixed list for names |
| A page | `dangerouslySetInnerHTML`, `innerHTML`, `v-html`, `{@html`, Markdown turned into HTML; links that may begin with `javascript:` | The framework's normal output, a known sanitizer, a check on the start of the link |
| The operating system | A command line built from text and handed to a system shell | A list of separate arguments, without a shell |
| Code | A function that turns text into running code, or loading an object format that can carry code | A plain data format and a fixed list of actions |
| A file path | A name from the request joined to a folder, also when unpacking an archive | A made-up name, or a check that the final path is still inside the folder |
| A request the server makes | An address from the user, for a preview, an import, an avatar or a webhook test. It can point at the server's own network | A fixed list of hosts, also checked after a redirect |
| A redirect | A `next` or `returnTo` value used as it came | Only paths inside the app |
| An XML parser | Outside entities switched on | Entities off, which many parsers have by default |

## Uploads

Is there a limit on size and type, and is the type checked on the server? An uploaded SVG or HTML
file that opens on the app's own address can act as the signed-in visitor.

## Errors

Does an error show the visitor a stack trace, a query or a setting? Is debug mode on in the settings that go live?

## Often harmless

- Text that is fixed in the code, or a number that was converted before it was used.
- Build scripts and tests that no visitor can reach.
- Query builders and template engines that escape by default. Look for the place where that is turned off.
