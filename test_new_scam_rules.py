"""Scams added in Dec 2026: 'Hi Mom' new-number, prize links, failed-payment
phishing, guaranteed investments, and links typed without http/www."""
import unittest

from experiment_v8 import extract_urls
from experiment_v10 import scan_message

SCAMS = [
    "Hi mom, I lost my phone, this is my new number. Please send R1500 to this account urgently",
    "Hi dad its me, my phone broke. Can you send me money on eWallet please, I'll explain later",
    "Congratulations! You won an iPhone 17. Claim at bit.ly/xyz",
    "Your Netflix subscription failed. Update payment at netflix-billing-help.com within 12 hours",
    "Invest R500 today and get R5000 in 7 days guaranteed. Bitcoin trading. WhatsApp me",
]
SAFE = [
    "Hey are we still meeting at 3pm for coffee?",
    "Mom can you pick me up from school at 2",
    "Your OTP is 482913. Do not share this code with anyone.",
    "Your Takealot order #123456 has been shipped and will arrive Tuesday.",
    "Thanks for the eggs, I'll pay you on Friday",
    "Dad I got my new number from Vodacom today, save it",
    "Visit sars.gov.za to file your return before the deadline.",
]


class NewRules(unittest.TestCase):
    def test_scams_are_high_risk(self):
        for message in SCAMS:
            with self.subTest(message=message):
                self.assertTrue(scan_message(message)["risk"].startswith("HIGH"))

    def test_everyday_messages_are_not_high_risk(self):
        for message in SAFE:
            with self.subTest(message=message):
                self.assertFalse(scan_message(message)["risk"].startswith("HIGH"))

    def test_bare_links_are_found_but_not_emails_or_prices(self):
        self.assertEqual(extract_urls("pay at post-redeliver.info/pay now"), ["post-redeliver.info/pay"])
        self.assertEqual(extract_urls("claim at bit.ly/xyz"), ["bit.ly/xyz"])
        for text in ("email me at john@gmail.com", "R19.99 fee", "version 1.2.3", "e.g. this"):
            self.assertEqual(extract_urls(text), [], text)


if __name__ == "__main__":
    unittest.main()
