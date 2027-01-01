# aiaway-blocklist

Blocks AI tools tied to sexual deepfakes, or to sexual content about children, that most family filters still let
through. It's short on purpose. [`blocklist.toml`](blocklist.toml) has every tool, why it's here, and the source.

## Use it

Add this to Pi-hole (Lists), AdGuard Home (Filters, DNS blocklists) or uBlock Origin (Filter lists, Import):

```
https://raw.githubusercontent.com/heathdutton/aiaway-blocklist/main/lists/adblock.txt
```

In Pi-hole, update Gravity afterwards. For anything else, take the plain names from
[`lists/domains.txt`](lists/domains.txt) and block each one with its subdomains.

It can't remove an AI that's built into another site, like Grok inside X.
[grokaway.com](https://grokaway.com) covers that, along with phones and tablets.

## What gets on the list

Both of these have to be true:

1. A regulator, a court case or a published investigation names the tool and ties it to sexual deepfakes of real people
   or sexual content about children. An allegation counts, and the entry says so.
2. At least two of the eight free family filters in `coverage.py` let it through. Most "undress" sites are blocked
   already, and a full list of them would be a directory for the wrong people.

## Add or remove a tool

Open an issue with the tool and a link to the source. If yours is listed and that's wrong or out of date, do the same.

To do it yourself, edit `blocklist.toml`, then:

```bash
python3 build.py      # checks the entries and writes lists/
python3 coverage.py   # asks the filters which ones they block
```

Free to copy into your own list, no credit needed ([CC0](LICENSE)).
