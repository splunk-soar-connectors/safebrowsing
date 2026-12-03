**Unreleased**
* Converted the app to the Splunk SOAR SDK
* Added a make request action for authenticated calls to the Google Safe Browsing API
* The app now requires Splunk SOAR 7.0.0 or later (previously 5.1.0) and Python 3.13 or 3.15
* Failed actions now start with "Action failure in <action>:" and no longer store Google's error body. The submitted URL or domain is kept.
* Requests to Google Safe Browsing now time out after 30 seconds
* HTTP redirects from Google Safe Browsing are no longer followed
* Test connectivity now reports "Test connectivity successful" and no longer stores the threat lists data
* Blank URL, domain and endpoint values are now rejected with a clear error