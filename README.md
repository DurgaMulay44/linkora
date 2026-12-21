# LinkedIn Linkora
A multi-user web app. Each person signs up with an email, password and your invite code, and gets their own profile, posts and LinkedIn connection. It works in any browser on desktop, Android and iPhone, and can be added to a phone's home screen.

## Run on your laptop
1. Install Node.js 20.12 or newer, then run `npm install`.
2. Copy `.env.example` to `.env` and fill it in.
3. In the LinkedIn developer portal, link your app to a Company Page, add "Share on LinkedIn" and "Sign In with LinkedIn using OpenID Connect", and add the redirect URL `http://localhost:3000/auth/callback`.
4. `npm start`, then open http://localhost:3000 and create an account with your invite code.

## Put it online so everyone can use it
1. Deploy the `Dockerfile` on a host that stays running (not one that sleeps).
2. Mount a persistent disk at `/data` (the Dockerfile saves data to `/data/data.json`). Do not mount it over `/app`.
3. Set the variables from `.env.example`. Set `BASE_URL` to your https address and `TRUST_PROXY=1` if the host uses a proxy.
4. Add `https://your-address/auth/callback` as a redirect URL in the LinkedIn app.
5. Share the address and the invite code. Each person clicks "Connect LinkedIn" once.

## Notes
- Each user's data is separate; every request is checked against the signed-in account.
- Passwords are stored hashed, LinkedIn tokens encrypted. Users can delete their account and data from the profile section.
- Ten wrong sign-in attempts lock that address for 5 minutes.
- LinkedIn sign-in lasts about 60 days. `/health` returns ok for hosting checks. `AI_LIMIT` caps AI use per user per hour.
- Only the invite code stops strangers from using your AI credit, so keep it private and change it if it leaks.

## AI without paying
Leave `ANTHROPIC_API_KEY` empty and set these in `.env`:
- **Google Gemini (free tier):** `AI_BASE_URL=https://generativelanguage.googleapis.com/v1beta/openai`, `AI_API_KEY=` your key from aistudio.google.com, `AI_MODEL=` a model ID shown as free there. Google may use free-tier prompts to improve its products, so keep private client details out of your profile.
- **Groq (free tier):** `AI_BASE_URL=https://api.groq.com/openai/v1`, key from console.groq.com, and a model ID from its model list.
- **Ollama (runs on your own computer, fully free and private):** install Ollama, run `ollama pull llama3.2`, then `AI_BASE_URL=http://localhost:11434/v1`, `AI_API_KEY=ollama`, `AI_MODEL=llama3.2`.

## Accounts, codes and password reset
- `INVITE_CODE` is a master code that works for any number of sign-ups. `INVITE_CODES` is an optional comma-separated list of one-time codes; each works once, so you can give every person their own.
- At sign-up each person sees a recovery key once. If they forget their password, they use "Forgot password?" with their email, the key and a new password. A reset gives a new key. Accounts made before this update have no key, so those users must make a new account.
- The app has five pages (Create, Posts, Assistant, Profile, Activity) in a menu at the bottom. Each post has a Copy button.

## AI features (Studio, Engage, Strategist, Analytics)
- **Studio:** 3 versions of a post in 4 styles, 5 hooks, hashtags, post improver, repurposing into 6 formats, and an 8-slide carousel you can edit and save as a PDF (choose "Save as PDF" in the print window).
- **Brand Intelligence:** the Profile page holds company, tone, writing preferences, past successful posts and documents. Every AI tool uses it.
- **Quality score:** the Score button on a post gives six scores out of 100 and suggestions. It is a writing check, not a prediction of LinkedIn results.
- **Calendar:** 7-day and 30-day idea plans, drag-and-drop rescheduling, and statuses (idea, draft, scheduled, published, failed).
- **Engage:** tone analysis, 3 comment or reply drafts and conversation starters. Nothing is posted for you.
- **Strategist:** a chat that remembers your conversation and uses your brand profile, posts and logged results.
- **Analytics:** post counts are real. Impressions, likes and follower numbers come from results you type in, or from clearly labelled demo data. LinkedIn's API access in this app cannot read them automatically.

## Weekly plan, knowledge base and reliability
- **Weekly plan (Profile page):** pick a theme and time for each day, a daily post limit and blackout dates. "Draft next week from my plan" on the Posts page writes drafts for the active days. Turn on automatic drafts and Linkora writes each draft 3 days before the slot and sends you a notification (the bell).
- **Knowledge base:** add case studies and claims with service, industry and client tags. Posts take their facts from here and show "Based on knowledge base" with the item titles. Confidential items are never sent to the AI unless you mark them public, and approval is blocked if a confidential client's name appears in the text.
- **Learns from your edits:** when you change an AI draft before approving, the pair is saved and used as style examples next time.
- **Publishing safety:** temporary LinkedIn errors are retried up to 3 times (after 1, 5 and 15 minutes). A final failure sends an alert. Posts never go out without an approval record.

## Teams and extras
- **Organisations and roles:** each sign-up creates its own organisation. An admin creates one-time invite codes (member, reviewer or admin) on the Team page; people who sign up with a code join that organisation. Data never crosses between organisations.
- **Review:** an admin can require reviewer approval before a member's post is scheduled. Reviewers approve or request changes; every decision is recorded on the post.
- **Shared library and Amplify:** teammates can share knowledge-base items (confidential items cannot be shared). When someone publishes, teammates get a notification with a suggested comment to post themselves.
- **Engage:** a daily checklist (target 5), a watch list of LinkedIn links, and comment drafts you copy and post yourself.
- **Reports:** weekly report, best-time hint from logged results (needs 3+ posts), and LinkedIn profile suggestions.
- The last admin cannot delete their account while other members remain.
