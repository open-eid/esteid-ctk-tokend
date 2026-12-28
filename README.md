# esteid-ctk-tokend

 * License: LGPL-2.1-or-later
 * &copy; Estonian Information System Authority
 * [Architecture of ID-software](https://open-eid.github.io)

## Components

 * EstEIDToken - CTK tokend extension implementation
 * EstEIDTokenApp - Blank application, contains CTK tokend extension

## Building
[![Build Status](https://github.com/open-eid/esteid-ctk-tokend/workflows/CI/badge.svg?branch=master)](https://github.com/open-eid/esteid-ctk-tokend/actions)
 
 1. Install dependencies from
   * [XCode](https://itunes.apple.com/en/app/xcode/id497799835?mt=12)

 2. Fetch the source

        git clone --recursive https://github.com/open-eid/esteid-ctk-tokend
        cd esteid-ctk-tokend

 3. Build

        xcodebuild -project EstEIDTokenApp.xcodeproj build

 4. Build installer package

        xcodebuild -project EstEIDTokenApp.xcodeproj -target package CODE_SIGN_IDENTITY="" CODE_SIGNING_REQUIRED=NO install

 5. Usage

        Execute blank "EstEIDTokenApp.app" application and it registers the extension.
        Open Safari and use site with client certificate requirement.

 6. Debug

        Open Console.app and filter subsystem ee.ria.EstEIDToken, or
        log stream --predicate 'subsystem == "ee.ria.EstEIDToken"' --level debug
        Digests, signatures and card responses are shown as <private>. To reveal them, sign
        EstEIDToken-debug-logging.mobileconfig (an unsigned profile is shown as unverified):
        security find-identity -v -p codesigning
        security cms -S -N "Apple Development: Your Name (ID)" \
          -i EstEIDToken-debug-logging.mobileconfig \
          -o /tmp/EstEIDToken-debug-logging-signed.mobileconfig
        Open the signed file, install it in System Settings -> General -> Device Management
        and reproduce the problem. The profile also stores debug messages:
        log show --predicate 'subsystem == "ee.ria.EstEIDToken"' --info --debug --last 1h
        Remove the profile when done.
        Load extension
        pluginkit -a EstEIDTokenApp.app/Contents/PlugIns/EstEIDToken.appex
        Unload extension
        pluginkit -r EstEIDTokenApp.app/Contents/PlugIns/EstEIDToken.appex
        List registered copies of the extension
        pluginkit -m -A -v -i ee.ria.EstEIDTokenApp.EstEIDToken
        List cards
        security list-smartcards
        List card parameters
        security export-smartcard
        Kill daemon (leaves ctkd with a stale connection, re-insert the card afterwards)
        ps aux |grep EstEIDToken.appex
        kill -9 PID

## References
* [ID-card technical documentation](https://www.id.ee/artikkel/id-kaardi-dokumentatsioon/)
* [Apple CryptoTokenKit smart card extension guide](https://developer.apple.com/documentation/cryptotokenkit/authenticating-users-with-a-cryptographic-token)
* [Apple example code](https://developer.apple.com/library/archive/samplecode/PIVToken/Introduction/Intro.html)
* [Belgium implementation](https://github.com/Fedict/eid-mw/tree/master/cardcomm/ctkToken)
* [OpenSC implementation](https://github.com/frankmorgner/OpenSCToken)

## Support
Official builds are provided through official distribution point [id.ee](https://www.id.ee/en/article/install-id-software/). If you want support, you need to be using official builds. Contact our support via www.id.ee for assistance.

Source code is provided on "as is" terms with no warranty (see license for more information). Do not file Github issues with generic support requests.
