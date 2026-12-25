# Payments, webhooks and the bill

The question: can a stranger pay less, get something for free, or spend the user's money?

## Payments

- **The price comes from the server.** If the amount, currency or plan comes from the browser, the buyer sets the price. The browser
  should send which product, and the server looks up what it costs.
- **Access follows the payment provider, not the thank-you page.** Opening the success page by hand should unlock
  nothing.
- Credits and stock are taken in one step in the database. Two requests at the same moment should not spend
  the same credit twice.
- Negative numbers, zero and very large numbers are refused.

## Webhooks and scheduled jobs

- **A webhook checks the signature** before it acts, over the raw body, with the provider's own method. Without
  it, anyone can send "this order is paid".
- The same event sent twice does the work once.
- A scheduled route checks who calls it. If the secret it compares with is missing, it should refuse, not let everyone in.
- Secrets are compared with a constant-time method.

## The bill

Look for every place where one request costs the user money: AI models, email, text messages, image work, maps, file
storage.

- Is the person signed in, and is there a limit per person and per day?
- Is there a maximum for input length, output length and file size?
- Can one request start many others, or a loop that never ends?
- Can the form send mail to any address with any text? Then strangers can send spam from the
  user's name.

Spending limits in the provider's dashboard are not in the code. Put them under Not checked and suggest that the
user sets one.
