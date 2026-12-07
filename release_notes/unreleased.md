**Unreleased**
* Converted the app to the Splunk SOAR SDK
* Added a make request action for authenticated calls to the Google Safe Browsing API
* The app now requires Splunk SOAR 7.0.0 or later (previously 5.1.0) and Python 3.13 or 3.15
* Defanged URLs and domains (for example hxxp://example[.]com) are now converted to their normal form before the lookup