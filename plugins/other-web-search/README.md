# Other Web Search

[На русском](README.ru.md)

Lets Astra search the web with a service of your choice: Brave Search, Tavily, Exa, or your own SearXNG.

## Set up

1. Open the plugin's settings and paste a key for each service you use, or your SearXNG address. One is enough.
2. Open Astra's AI settings, find **Web search** and choose **Other Web Search**.

| Service | Where to create a key |
|---|---|
| Brave Search | api-dashboard.search.brave.com |
| Tavily | app.tavily.com |
| Exa | dashboard.exa.ai |
| SearXNG | No key: enter your server's address |

The services bill you for what you use, by their own prices.

## Several services

**Search first with** sets which service is asked first. If it does not answer or its plan is used up, the plugin asks the others you have set up.

## SearXNG

Turn on JSON output on the server: add `json` to `search.formats` in `settings.yml`. A server on your computer or home network can use `http://`; one on the internet needs `https://`.

## Your data

The plugin sends the search query, and the country, language and period if Astra set them, only to the services you set up, straight from your computer. It stores nothing on disk. Each service handles what it receives under its own terms.
