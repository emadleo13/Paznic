# Outreach — finding the first customers

Before using any outreach template, confirm that the production website and
scanner are operational, that the target domain is authorized for assessment,
and that the recipient has requested the information or otherwise provided a
valid basis for the communication. This document is a planning reference; it
does not authorize unsolicited commercial messages. The examples below are
historical and must be adapted to the current product scope and verified
operational capabilities.

---

## 1. The sending setup (read before sending anything)

**Do not send cold email through Resend, and do not send it from `paznic.eu`.**

Two separate reasons, both of which break the product rather than merely
annoying someone:

1. **Resend forbids cold email.** Their acceptable-use policy requires every
   recipient to have opted in; accounts running cold campaigns get suspended.
   Resend is what delivers customer security alerts — losing it means the
   watchman goes mute.
2. **Domain reputation is one-way.** `paznic.eu` has no sending history. If its
   first real traffic is unsolicited mail, spam filters will learn that before
   they learn anything else, and customer alerts will start landing in spam.
   You will not get a notification when that happens.

For recipients who have requested a conversation, personal follow-up can come
from **`emadai.dev`** — the consultancy domain — from a real mailbox. Sending
by hand or at low volume does not replace the permission rules below.
`paznic.eu` and Resend remain reserved for opted-in product communications.

A brand-new throwaway domain was the other option and is the worse one: no
sending history is the classic spam signature, and there is nothing behind it a
suspicious recipient can check. `emadai.dev` has years of history, a real person,
a portfolio and testimonials, in the same market as the people being written to.

The cost of that choice: if the domain's reputation is damaged, consulting mail
suffers with it. That is the reason for the volume ceiling, and the reason the
mail is written rather than generated.

### Closing the loop between the two domains

A stranger who receives an unsolicited email about their site's security asks
one question before any other: *is this a real person, or is this the attack?*
They answer it by looking up the sender's domain. So the two sites have to point
at each other, visibly, from both directions:

- **emadai.dev** — the "What I build" section on the home page, plus a Products
  link in the footer (`components/sections/Products.tsx` in that repo).
- **paznic.eu** — the "Who is behind Paznic" block with a name, a face and a
  link back (`app/_components/built-by.tsx`), on the home page, in the footer,
  and — most importantly — on `/s/<id>`, which is where the email lands.

If either side is removed, the message reads as spam. Check both before a
campaign.

### Legal basis (EU / Romania)

GDPR legitimate interest is not a blanket permission to send marketing email.
Romania's Law 506/2004, Article 12, sets separate rules: paragraph (1) addresses
prior express consent for commercial electronic communications; paragraph (2)
contains a limited existing-customer exception; paragraph (4) also applies the
relevant rules to legal-person subscribers. A public `contact@` address, B2B
recipient, personalised wording or small volume does not itself establish
permission.

Sources: [official legislative portal](https://legislatie.just.ro/Public/DetaliiDocument/257056)
and [government-published consolidated text through May 2019](https://bt.prefectura.mai.gov.ro/wp-content/uploads/sites/25/2021/03/Legea-506-2004.pdf).
Check the current applicable rules before relying on any exception.

For this pilot, use requested demos, introductions and opted-in follow-up.
Record the source and scope of permission, identify the sender accurately,
provide a working reply/opt-out address, and honour objections. An existing
relationship alone does not establish that the existing-customer exception
applies. Obtain a Romanian specialist's assessment before starting unsolicited
commercial email; a GDPR assessment alone does not settle the sending rules.

---

## 2. Building the list

Do this by hand, from public sources, and keep it small. A hundred well-chosen
Romanian businesses beat ten thousand scraped ones: the pitch only lands if the
finding is real and the business is the kind that would pay.

Good sources: local business directories, chamber-of-commerce listings,
industry associations, Google Maps for a city and a trade ("cofetărie
Timișoara"), and Facebook business pages that link to a website.

Who to prefer:

- Has a website that matters to the business — a shop, a booking page, a
  clinic, a restaurant with orders.
- Small enough to have no IT department. That is the whole market.
- Uses WordPress or a similar CMS — more likely to have something real to find.

Put one domain per line in a text file, then:

```bash
npm run outreach -- domains.txt --lang ro          # readable, worst score first
npm run outreach -- domains.txt --lang ro --csv    # for a mail merge
```

It scans each site passively, stores the result, and gives you a shareable
`paznic.eu/s/<id>?lang=ro` link plus the single most alarming true finding to
use as the subject line. It sorts worst-first: those are the people for whom
the message is most obviously true, and the most likely to reply.

**Always pass `--lang ro` for Romanian outreach.** It does two things: the
subject fragment comes back in Romanian, and the share link carries `?lang=ro`
so the page opens in Romanian. A Romanian email that opens an English page
loses the reader at the exact moment they are deciding whether to trust it.

Only `/s/<id>` is translated — the rest of paznic.eu is English. That is
deliberate: it is the only page a stranger is sent to directly, so it is the
only one that has to be. The subject fragments live in `RO_HEADLINE` in
`lib/outreach-headline.ts`, keyed on finding fingerprints (header findings are
phrased from the header name). `scripts/test-outreach.ts` fails if any finding
the public checks can raise has no Romanian phrase — when you add a check or a
fingerprint, add its phrase there too.

**Scan before you write.** An email that says "your certificate expires in six
days" converts; one that says "click to find out" does not.

### Pick the address the owner actually reads

The first batch bounced on `contact@casteltransilvania.ro`: a permanent 550
5.1.1 from Google, on a domain whose MX records are Google's. The mailbox had
simply never been created. The site publishes that address anyway — next to
`casteltransilvania@gmail.com`, which is the one they read.

That is the common shape for a business this size. The domain address exists on
the contact page because a web designer put it there; the free-provider address
is where the mail actually goes. So:

- **When a site publishes both a domain address and a Gmail/Yahoo one, write to
  the free-provider address.** It looks less professional and it is the one that
  works.
- **An MX record proves nothing.** The domain above had valid Google MX and
  still had no such user. MX tells you the domain can receive mail somewhere,
  not that the mailbox in front of the `@` exists.
- **Re-read the contact page on send day**, the same way the scan is re-run.
  Addresses go stale exactly like findings do.

Verifying mailboxes by opening an SMTP session and stopping at `RCPT TO` is the
technique that would actually answer this, and it is the wrong tool here: many
hosts accept everything or refuse the probe outright, so the answer is often
wrong, and probing from the sending domain is the kind of behaviour that costs
reputation — the one asset this whole plan is built on protecting. Read the
contact page instead.

**Bounces are not free.** A hard bounce is the single worst signal a young
sending domain can produce, and `emadai.dev` is in warm-up. One bounce in six is
far above the ~2% that mailbox providers treat as normal. Losing a prospect to a
dead address costs one prospect; teaching Gmail that this domain mails
non-existent people costs every message after it.

### Is it reaching the inbox? The seed test

Silence has two very different causes — the mail went to spam, or it arrived
and nobody cared — and nothing on the receiving side tells you which. The
open counter on `/s/<id>` (`npm run outreach:views`) does not settle it
either: it counts clicks, and the finding is already in the email body, so a
reader can get the whole point without clicking. At a few percent click rate,
zero clicks on a handful of links is the expected result even when every
message was read.

The test that does settle it takes ten minutes and costs nothing:

1. Copy one real email exactly — same subject, same body, same link.
2. Send it from `emad@emadai.dev` to one Gmail, one Yahoo and one
   Outlook/Hotmail address. Use addresses that have **never** exchanged mail
   with `emadai.dev`: a provider that has seen you before is kinder to you,
   and the recipients have not.
3. Check where each landed: Inbox, Promotions, or Spam. Do not click the link
   (it would count as a reader).
4. Optionally, send the same copy to the address mail-tester.com gives you:
   it scores the message and names the reasons.

Spam at Yahoo or Gmail means stop sending until it is fixed — the recipients
are on exactly those providers, and more volume only teaches them faster.
Inbox everywhere means the mail is being delivered and the silence is about
the message, the offer, or simply time.

One risk worth knowing when reading the result: an unsolicited message from
an unknown sender, about security, mentioning fake invoices, with a link to a
young domain, is structurally close to a phishing email. That is what filters
look for. If the seed lands in spam, that shape is the first suspect — not
SPF/DKIM, which pass.

### Test the address you print, not just the one you send from

The seed test above checks outbound mail. It says nothing about the address in
the signature, and that one is easier to get wrong: `contact@paznic.eu` is
forwarded (ImprovMX → a Gmail account), and a forwarded message arrives with
the original `From:` but delivered by someone else's servers, which is exactly
the shape SPF was invented to distrust. It can therefore be filed as spam
while looking, from the sender's side, perfectly delivered.

So send one message to the published address too, and check **where it landed,
not just whether it arrived**. Then make it stick: a filter on the receiving
account (`to:paznic.eu` → never send to spam) is worth more than any DNS
change, because it survives whatever the forwarder does to the headers.

This address is not decoration. It is in every outreach signature, so the most
cautious prospect — the one who will not reply directly to a stranger but will
write to the company address — lands there. It is also `LEGAL.privacyEmail`,
which a privacy policy promises to answer within 30 days. A spam folder is not
an answer.

Check the spam folder before concluding that nobody replied.

---

## 3. Requested follow-up template (Romanian)

> Use only after the recipient requests information and approves the domain
> check. Have a native speaker review it. For agency conversations, adapt
> the scope and offer to capabilities that have been verified at the time.

**Subject:** use the headline from the scan, verbatim and factual. For example:
`{domain} — certificatul SSL expiră în 6 zile`
`{domain} — 5 setări de securitate lipsesc`

**Body:**

```
Bună ziua,

Mă numesc Emad. Construiesc Paznic, un serviciu care verifică site-urile
firmelor mici din România și explică problemele de securitate pe înțelesul
tuturor.

În urma discuției noastre și cu acordul dumneavoastră, am verificat {domain}
din exterior — exact cum face browserul oricărui
vizitator. Nu am accesat nimic, nu am modificat nimic și nu am nevoie de nicio
parolă. Am găsit:

  {headline}

Rezultatul complet, cu scorul: {share_url}

Am scris pentru că mi s-a părut ceva ce ați vrea să știți, nu ca să vă vând
ceva. Dacă vreți să vă explic ce înseamnă și cum se rezolvă, răspundeți la
acest mesaj — o fac gratuit, chiar dacă nu deveniți client.

Am găsit adresa pe site-ul dumneavoastră public. Dacă nu doriți să vă mai
scriu, răspundeți cu „stop" și nu veți mai primi nimic de la mine.

Cu respect,
Emad
Consultant AI & dezvoltator software — emadai.dev/ro
Paznic — paznic.eu — contact@paznic.eu
{adresa poștală}
```

Why it is shaped this way:

- **The first paragraph answers "are you attacking me?"** before anything else.
  A stranger writing to you about your security is indistinguishable from a
  threat until they explain themselves. "Din exterior, exact cum face browserul
  oricărui vizitator" is the sentence that does the work.
- **One specific true finding**, not a list and not an adjective. Nothing
  converts like accuracy, and nothing burns trust faster than exaggeration.
- **The offer is help, not a purchase.** The free explanation is worth more as
  a conversation opener than as revenue, and it is the fastest way to learn
  what these businesses actually worry about — which is the point of this whole
  phase.
- **Opt-out and source disclosure** are legally required and cost two lines.
- **The signature names both domains.** The message arrives from `emadai.dev`
  and points at `paznic.eu`; if the recipient has to work out the relationship
  themselves, they will guess "spam". Naming both, with the consultancy first,
  makes the sender a person with a product rather than a product with no owner.

---

## 4. Facebook group post (Romanian)

Different register — a community post that gets deleted for being an ad is
worse than no post. Lead with the free thing, not the company.

```
Salut! 👋

Am construit un instrument gratuit care verifică dacă site-ul firmei tale are
probleme de securitate: certificatul SSL, dacă cineva poate trimite emailuri în
numele domeniului tău, și câteva alte lucruri pe care atacatorii le caută
primele.

Durează 10 secunde, nu cere cont și nu atinge site-ul în niciun fel — se uită
din exterior, exact ca browserul unui vizitator.

👉 paznic.eu

L-am făcut pentru că uneltele de securitate sunt fie scumpe, fie scrise
într-un limbaj pe care nu-l înțelege nimeni. Aici primești explicația în
română, pe înțelesul tuturor.

Sunt curios ce scoruri ies — scrieți în comentarii dacă vreți să vă explic ce
înseamnă rezultatul. 🙂
```

Post to one or two groups a day, not ten. Reply to every comment personally —
the replies are the customer discovery, and they are worth more than the
clicks. Read each group's rules first; some require asking a moderator before
posting anything with a link.

---

## 5. What to listen for

This phase exists to answer one question: **will a small business pay ~€9 a
month for this?** The scans and the emails are instruments for getting into
conversations where that can be asked.

Worth writing down after every reply:

- Did they already know about the problem?
- Who do they call when the website breaks?
- Have they ever paid for anything related to the website beyond hosting?
- What would have to be true for them to pay monthly?

Three people saying "yes, and here's my card" is the signal to build Stripe.
Thirty polite thank-yous with no interest is a signal too, and a much cheaper
one to receive now than after building billing.
