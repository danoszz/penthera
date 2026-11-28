section: Fixed
docs: none, tests only and nothing changes for users

- **Two findings from Vercel Security Review of 22 November have tests now.**
  Both no longer reproduce. A download piped into a wrapped shell through fish's
  `1>|`, `2>|` or `&>|` is reported (01M826TST03SK5EX81H6YP0VW6), and fish pipes
  whose targets hold escaped apostrophes scan in linear time
  (01M827FM8KJE9Y8792KYP68V2S). The tests keep both that way.
