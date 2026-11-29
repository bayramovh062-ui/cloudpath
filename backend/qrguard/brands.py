"""Brands that phishing pages commonly imitate.

`keywords` are lowercase tokens we look for inside a link's host name.
`official` are the registrable domains that really belong to the brand.

NOTE: this list is partial and was written from general knowledge. Verify the
official domains (especially the local Azerbaijani ones) before relying on it.
"""

BRANDS = [
    {"name": "AWS", "keywords": ("aws", "amazon"),
     "official": {"amazon.com", "amazonaws.com", "awsapps.com", "amazon.de", "amazon.co.uk"}},
    {"name": "Microsoft", "keywords": ("microsoft", "microsoftonline", "office365", "outlook"),
     "official": {"microsoft.com", "microsoftonline.com", "office.com", "office365.com",
                  "live.com", "outlook.com", "azure.com", "sharepoint.com"}},
    {"name": "Google", "keywords": ("google", "gmail"),
     "official": {"google.com", "gmail.com", "googleapis.com", "googleusercontent.com", "gstatic.com"}},
    {"name": "Okta", "keywords": ("okta",), "official": {"okta.com", "oktapreview.com"}},
    {"name": "GitHub", "keywords": ("github",), "official": {"github.com", "githubusercontent.com", "github.io"}},
    {"name": "PayPal", "keywords": ("paypal",), "official": {"paypal.com"}},
    {"name": "Apple", "keywords": ("apple", "icloud"), "official": {"apple.com", "icloud.com"}},
    {"name": "Facebook", "keywords": ("facebook",), "official": {"facebook.com", "fb.com"}},
    # Local services
    {"name": "Kapital Bank", "keywords": ("kapitalbank",), "official": {"kapitalbank.az"}},
    {"name": "Birbank", "keywords": ("birbank",), "official": {"birbank.az"}},
    {"name": "PASHA Bank", "keywords": ("pashabank",), "official": {"pashabank.az"}},
    {"name": "Azercell", "keywords": ("azercell",), "official": {"azercell.com"}},
    {"name": "Bakcell", "keywords": ("bakcell",), "official": {"bakcell.com"}},
    {"name": "Millikart", "keywords": ("millikart",), "official": {"millikart.az"}},
    {"name": "ASAN", "keywords": ("asan",), "official": {"asan.gov.az", "e-gov.az"}},
]
