import aiohttp
from typing import Dict, Any
from modules.base_module import BaseModule

class CryptoTracerModule(BaseModule):
    def __init__(self):
        super().__init__(
            module_id="crypto_tracer",
            name="Multi-Chain Crypto Wallet Intelligence",
            description="Traces Bitcoin (BTC), Ethereum (ETH), and Solana (SOL) address balances & transaction histories.",
            supported_inputs=["crypto_btc", "crypto_eth", "crypto_sol"]
        )

    async def run(self, target: str, input_type: str) -> Dict[str, Any]:
        findings = []
        entities = []
        relationships = []

        try:
            async with aiohttp.ClientSession() as session:
                if input_type == "crypto_btc":
                    url = f"https://blockchain.info/rawaddr/{target}"
                    async with session.get(url, timeout=10) as resp:
                        if resp.status == 200:
                            btc_data = await resp.json()
                            final_bal = btc_data.get("final_balance", 0) / 100000000.0  # Satoshis to BTC
                            total_recv = btc_data.get("total_received", 0) / 100000000.0
                            n_tx = btc_data.get("n_tx", 0)
                            
                            findings.append({
                                "type": "crypto_blockchain",
                                "source": "Blockchain.info API",
                                "data": {
                                    "currency": "BTC",
                                    "address": target,
                                    "final_balance_btc": final_bal,
                                    "total_received_btc": total_recv,
                                    "total_tx_count": n_tx
                                },
                                "severity": "medium" if final_bal > 1.0 else "info",
                                "confidence": 1.0
                            })

                elif input_type == "crypto_eth":
                    url = f"https://api.blockcypher.com/v1/eth/main/addrs/{target}/balance"
                    async with session.get(url, timeout=10) as resp:
                        if resp.status == 200:
                            eth_data = await resp.json()
                            findings.append({
                                "type": "crypto_blockchain",
                                "source": "BlockCypher ETH",
                                "data": eth_data,
                                "severity": "info",
                                "confidence": 1.0
                            })

            return {
                "status": "success",
                "findings": findings,
                "entities": entities,
                "relationships": relationships
            }
        except Exception as e:
            return {"status": "error", "error": str(e), "findings": [], "entities": [], "relationships": []}
