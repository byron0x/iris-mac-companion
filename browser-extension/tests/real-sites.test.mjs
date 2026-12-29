// Real sites the scam list must never block, and the check that keeps finding them (tools/check-real-sites.mjs).
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { listedHost } from '../threat-data.mjs';
import { protocolSites, blockedSites, undecided } from '../tools/check-real-sites.mjs';

const data = file => JSON.parse(readFileSync(new URL('../data/' + file, import.meta.url)));
const list = new Set(data('crypto-phishing.json'));

// 371 popular sites: Google, social networks, shops, hosting and site builders, exchanges, wallets, DeFi apps,
// news and the HANS and IRIS sites. Gathered by hand on 29 Dec 2026.
const POPULAR = `
google.com www.google.com mail.google.com accounts.google.com maps.google.com play.google.com sites.google.com
docs.google.com drive.google.com forms.gle calendar.google.com youtube.com youtu.be gmail.com blogspot.com
x.blogspot.com blogger.com facebook.com instagram.com whatsapp.com web.whatsapp.com messenger.com threads.net x.com
twitter.com t.co linkedin.com lnkd.in reddit.com redd.it tiktok.com pinterest.com snapchat.com telegram.org
web.telegram.org t.me telegram.me telegra.ph discord.com discord.gg discordapp.com cdn.discordapp.com wikipedia.org
en.wikipedia.org amazon.com amazon.co.uk ebay.com aliexpress.com mercadolibre.com.ar mercadopago.com walmart.com
etsy.com shopify.com myshopify.com a.myshopify.com apple.com icloud.com microsoft.com live.com outlook.com
office.com sharepoint.com onedrive.live.com bing.com yahoo.com duckduckgo.com brave.com proton.me protonmail.com
netflix.com spotify.com twitch.tv github.com gist.github.com foo.github.io github.io gitlab.com foo.gitlab.io
bitbucket.org stackoverflow.com npmjs.com vercel.com vercel.app foo.vercel.app netlify.com netlify.app
foo.netlify.app cloudflare.com pages.dev foo.pages.dev workers.dev foo.workers.dev r2.dev web.app foo.web.app
firebaseapp.com herokuapp.com onrender.com render.com railway.app up.railway.app fly.dev replit.com replit.app
replit.dev glitch.me surge.sh ngrok.io ngrok-free.app trycloudflare.com notion.so notion.site foo.notion.site
gitbook.io foo.gitbook.io gitbook.com medium.com substack.com foo.substack.com mirror.xyz paragraph.xyz
wordpress.com foo.wordpress.com wixsite.com foo.wixsite.com wix.com squarespace.com weebly.com webflow.io
foo.webflow.io framer.app framer.website foo.framer.website carrd.co foo.carrd.co linktr.ee bio.link beacons.ai
typeform.com foo.typeform.com jotform.com canva.com canva.site figma.com airtable.com trello.com slack.com zoom.us
dropbox.com wetransfer.com mega.nz mediafire.com archive.org web.archive.org ipfs.io dweb.link cloudflare-ipfs.com
arweave.net bit.ly tinyurl.com is.gd cutt.ly rebrand.ly s3.amazonaws.com foo.s3.amazonaws.com amazonaws.com
cloudfront.net azurewebsites.net blob.core.windows.net googleusercontent.com appspot.com storage.googleapis.com
run.app binance.com www.binance.com coinbase.com www.coinbase.com wallet.coinbase.com kraken.com okx.com
web3.okx.com bybit.com kucoin.com bitfinex.com gemini.com crypto.com bitstamp.net gate.io gate.com mexc.com htx.com
bitget.com bingx.com uniswap.org app.uniswap.org aave.com app.aave.com curve.fi curve.finance compound.finance
app.compound.finance makerdao.com sky.money lido.fi stake.lido.fi rocketpool.net eigenlayer.xyz app.eigenlayer.xyz
pendle.finance app.pendle.finance gmx.io app.gmx.io dydx.exchange dydx.trade hyperliquid.xyz app.hyperliquid.xyz
jup.ag raydium.io orca.so pump.fun phantom.app phantom.com solflare.com metamask.io portfolio.metamask.io rabby.io
rainbow.me trustwallet.com ledger.com www.ledger.com trezor.io suite.trezor.io walletconnect.com
walletconnect.network reown.com safe.global app.safe.global gnosis-safe.io opensea.io blur.io magiceden.io
rarible.com foundation.app zora.co etherscan.io basescan.org arbiscan.io optimistic.etherscan.io polygonscan.com
bscscan.com solscan.io blockscout.com dexscreener.com www.dextools.io dextools.io geckoterminal.com coingecko.com
www.coingecko.com coinmarketcap.com defillama.com dune.com nansen.ai arkhamintelligence.com arkm.com debank.com
zapper.xyz zapper.fi zerion.io app.zerion.io revoke.cash 1inch.io app.1inch.io paraswap.io cow.fi swap.cow.fi
kyberswap.com matcha.xyz sushi.com pancakeswap.finance balancer.fi velodrome.finance aerodrome.finance across.to
stargate.finance hop.exchange synapseprotocol.com debridge.finance app.debridge.finance bridge.arbitrum.io
arbitrum.io optimism.io app.optimism.io base.org bridge.base.org polygon.technology zksync.io linea.build scroll.io
starknet.io blast.io mantle.xyz avax.network solana.com ethereum.org bitcoin.org near.org cosmos.network
polkadot.network sui.io aptoslabs.com ton.org tron.network virtuals.io app.virtuals.io galxe.com app.galxe.com
layer3.xyz zealy.io guild.xyz collab.land snapshot.org snapshot.box tally.xyz ens.domains app.ens.domains
farcaster.xyz warpcast.com lens.xyz polymarket.com kalshi.com superseed.xyz app.superseed.xyz
mintfield.superseed.xyz joinhans.io earn.joinhans.io app.joinhans.io undercoveriris.io app.undercoveriris.io
withluma.app www.withluma.app infura.io alchemy.com quicknode.com openai.com chatgpt.com claude.ai anthropic.com
gemini.google.com perplexity.ai huggingface.co paypal.com stripe.com checkout.stripe.com wise.com revolut.com
venmo.com cash.app robinhood.com tradingview.com www.tradingview.com bloomberg.com nytimes.com bbc.com cnn.com
theguardian.com coindesk.com cointelegraph.com theblock.co decrypt.co binance.us bnbchain.org
`.trim().split(/\s+/);

test('none of 371 popular sites is blocked, nor any address below them', () => {
  assert.equal(POPULAR.length, 371);
  assert.equal(new Set(POPULAR).size, 371);
  const blocked = POPULAR.map(host => [host, listedHost(host, list)]).filter(([, hit]) => hit);
  assert.deepEqual(blocked, []);
});

test('real exchanges a source listed by mistake are never blocked; their look-alikes are', () => {
  for (const host of ['velodrome.finance', 'www.velodrome.finance', 'app.velodrome.finance', 'coinw.com', 'www.coinw.com'])
    assert.equal(listedHost(host, list), null, host);
  for (const host of ['claim-velodrome.finance', 'cn-coinw.com']) assert.equal(listedHost(host, list), host, host);
  const own = data('safe-hosts.json').hosts.map(x => x.host);
  for (const host of ['velodrome.finance', 'www.velodrome.finance', 'coinw.com', 'www.coinw.com']) assert.ok(own.includes(host), host);
  const kept = data('source.json').neverBlocked.filter(x => x.reason === 'safe list').map(x => x.host);
  assert.ok(kept.includes('velodrome.finance') && kept.includes('www.coinw.com'), 'source.json records what the safe list kept out');
});

test('the check fails on a blocked site worth $1 million or more until someone decides', () => {
  const sites = protocolSites([
    { name: 'Big Exchange', url: 'https://big.example', tvl: 5e6 },
    { name: 'Big Exchange V2', url: 'https://big.example/v2', tvl: 1e6 },
    { name: 'Small', url: 'https://www.small.example', tvl: 2e5 },
    { name: 'Fine', url: 'https://fine.example', tvl: 9e9 },
    { name: 'No site', url: '', tvl: 1e9 },
  ]);
  const blocked = blockedSites(sites, new Set(['big.example', 'small.example']));
  assert.deepEqual(blocked.map(b => [b.host, b.address, b.listing, b.value]), [['big.example', 'big.example', 'big.example', 6e6], ['www.small.example', 'www.small.example', 'small.example', 2e5]]);
  assert.deepEqual(undecided(blocked, [], 1e6).map(b => b.host), ['big.example']);
  assert.deepEqual(undecided(blocked, [{ host: 'www.big.example', decision: 'keep blocked' }], 1e6), [], 'a decision covers the www address too');
  // Listed only with www: people who type the www address are blocked, so it counts.
  assert.equal(blockedSites(protocolSites([{ name: 'W', url: 'https://w.example', tvl: 2e6 }]), new Set(['www.w.example']))[0]?.address, 'www.w.example');
});

test('every reviewed decision has a reason, and the check is never packaged', () => {
  const reviewed = JSON.parse(readFileSync(new URL('../tools/real-sites-reviewed.json', import.meta.url))).sites;
  assert.ok(reviewed.length && reviewed.every(r => r.host && r.decision && r.reason));
  const packager = readFileSync(new URL('../package.py', import.meta.url), 'utf8');
  assert.ok(!packager.includes('tools/') && !packager.includes('check-real-sites'));
});
