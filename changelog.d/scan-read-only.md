section: Security

- **A URL scan could delete or overwrite data in the app it checked.** If the app published an
  OpenAPI file that lists `DELETE`, `PUT` or `PATCH` on a route with an id, the access check
  sent those requests with the ids 1, 2, 999, 0 and admin. It happened in every profile,
  with your sign-in token if you gave one, in every version up to 2.6.0. The check now sends
  only `GET`. A second limit in the HTTP client refuses `PUT`, `PATCH` and `DELETE` in every scan
  except `--adaptive` and templates you bring, and in a default scan every `POST` except one
  invalid login and one GraphQL schema query. If you scanned an app with such a file, check
  its records with those ids.
- **A default URL scan leaves routes that name an action alone**, such as `/api/cron/cleanup` or
  `/users/{id}/delete`: some apps act on a plain visit. It doesn't guess such addresses, doesn't
  visit the ones in the app's OpenAPI file, `robots.txt`, its own scripts or, with `--recon`,
  public archives, and tries no parameters such as `action` or `delete`. The report counts the
  routes it left out and names up to five; the JSON report lists up to 50. A finding in an older
  report counts as not checked again, and not as resolved, when this run left out its route or
  parameter. It goes by the name, and it follows the redirects your app sends, so prefer a
  staging copy.
- An OpenAPI file with an empty method entry, or a summary that isn't text, no longer stops the scan.
