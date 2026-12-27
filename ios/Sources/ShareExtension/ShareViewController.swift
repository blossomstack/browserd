import SwiftUI
import UIKit
import UniformTypeIdentifiers

@objc(ShareViewController)
final class ShareViewController: UIViewController {
    override func viewDidLoad() {
        super.viewDidLoad()
        view.backgroundColor = .systemBackground

        extractSharedURL { [weak self] sharedURL in
            guard let self else { return }
            DispatchQueue.main.async {
                let rootView = ShareSecretView(
                    initialURL: sharedURL,
                    onDone: { [weak self] in
                        self?.extensionContext?.completeRequest(returningItems: nil, completionHandler: nil)
                    },
                    onCancel: { [weak self] in
                        let err = NSError(
                            domain: "com.browserd.key.share",
                            code: 0,
                            userInfo: [NSLocalizedDescriptionKey: "User cancelled"]
                        )
                        self?.extensionContext?.cancelRequest(withError: err)
                    }
                )
                let host = UIHostingController(rootView: rootView)
                self.addChild(host)
                host.view.translatesAutoresizingMaskIntoConstraints = false
                self.view.addSubview(host.view)
                NSLayoutConstraint.activate([
                    host.view.topAnchor.constraint(equalTo: self.view.topAnchor),
                    host.view.bottomAnchor.constraint(equalTo: self.view.bottomAnchor),
                    host.view.leadingAnchor.constraint(equalTo: self.view.leadingAnchor),
                    host.view.trailingAnchor.constraint(equalTo: self.view.trailingAnchor),
                ])
                host.didMove(toParent: self)
            }
        }
    }

    private func extractSharedURL(completion: @escaping (String) -> Void) {
        guard let items = extensionContext?.inputItems as? [NSExtensionItem] else {
            completion("")
            return
        }

        let providers = items.compactMap(\.attachments).flatMap { $0 }

        // Prefer UTType.url (Mobile Chrome & Safari share sheets provide this directly)
        if let urlProvider = providers.first(where: { $0.hasItemConformingToTypeIdentifier(UTType.url.identifier) }) {
            urlProvider.loadItem(forTypeIdentifier: UTType.url.identifier, options: nil) { item, _ in
                if let url = item as? URL {
                    completion(url.absoluteString)
                } else if let str = item as? String {
                    completion(str)
                } else {
                    completion("")
                }
            }
            return
        }

        // Fallback to plainText (extract first URL if present)
        if let textProvider = providers.first(where: { $0.hasItemConformingToTypeIdentifier(UTType.plainText.identifier) }) {
            textProvider.loadItem(forTypeIdentifier: UTType.plainText.identifier, options: nil) { item, _ in
                if let str = item as? String {
                    completion(str)
                } else {
                    completion("")
                }
            }
            return
        }

        completion("")
    }
}
