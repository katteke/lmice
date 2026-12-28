// The smallest iOS app: lmice ios's own end-to-end check (push it, build it,
// install it; lmicego/ios.go). One screen, no assets, no dependencies.
import SwiftUI

@main
struct HelloApp: App {
    var body: some Scene {
        WindowGroup {
            Text("Hello from lmice ios")
                .padding()
        }
    }
}
