# Outreach — finding the first customers

Everything here assumes the product is already useful, which it now is. The
binding constraint is that nobody knows it exists.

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

**So:** buy a second, cheap domain for outreach (e.g. a `.com` variant), send
from a normal mailbox or a tool built for outreach, start at 10–20 messages a
day and grow slowly. `paznic.eu` sends only to people who signed up.

### Legal basis (EU / Romania)

B2B cold email is lawful in the EU under **legitimate interest** (GDPR Art.
6(1)(f)) — no prior consent required — provided you can show a real business
reason, process the minimum data, and honour objections. Conditions to actually
meet:

- Write to **role addresses** (`contact@`, `office@`, `info@`), not to a named
  person's inbox, wherever possible.
- Say **who you are** and **where you got the address**.
- Give a **one-line opt-out** and honour it immediately and permanently.
- Include a **postal address**.
- Keep a short written **Legitimate Interest Assessment** — a paragraph on why
  this contact is proportionate. It costs ten minutes and is the thing a
  regulator asks for.

Each member state implemented ePrivacy differently. Have a Romanian specialist
confirm the local position once, before volume.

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
npm run outreach -- domains.txt          # readable, worst score first
npm run outreach -- domains.txt --csv    # for a mail merge
```

It scans each site passively, stores the result, and gives you a shareable
`paznic.eu/s/<id>` link plus the single most alarming true finding to use as
the subject line. It sorts worst-first: those are the people for whom the
message is most obviously true, and the most likely to reply.

**Scan before you write.** An email that says "your certificate expires in six
days" converts; one that says "click to find out" does not.

---

## 3. Cold email template (Romanian)

> Have a native speaker read this once before you send it at volume.

**Subject:** use the headline from the scan, verbatim and factual. For example:
`{domain} — certificatul SSL expiră în 6 zile`
`{domain} — 5 setări de securitate lipsesc`

**Body:**

```
Bună ziua,

Mă numesc Emad. Construiesc Paznic, un serviciu care verifică site-urile
firmelor mici din România și explică problemele de securitate pe înțelesul
tuturor.

Am verificat {domain} din exterior — exact cum face browserul oricărui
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
