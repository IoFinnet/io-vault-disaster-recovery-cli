// BONY-3613 spike: a bare WKWebView with no Wails, run in the same App Sandbox as dr-desktop. If it
// stays blank without network.client too, the blank window comes from WebKit, not from Wails.
// Loads an inline HTML string, then a page from a custom scheme handler (the way Wails serves its
// assets), and prints WKPROBE lines. Build: clang -fobjc-arc -framework Cocoa -framework WebKit.
#import <Cocoa/Cocoa.h>
#import <WebKit/WebKit.h>
#include <arpa/inet.h>
#include <errno.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

// Private but stable libsystem_sandbox call, also used by dr-desktop: non-zero when sandboxed.
extern int sandbox_check(pid_t pid, const char *operation, int type);

static const NSTimeInterval kStepTimeout = 25;

static void say(NSString *fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  NSString *s = [[NSString alloc] initWithFormat:fmt arguments:ap];
  va_end(ap);
  printf("WKPROBE %s\n", s.UTF8String);
  fflush(stdout);
}

// A plain TCP connect from the app process itself, so each run shows whether the sandbox blocks it.
static NSString *tcpProbe(void) {
  int fd = socket(AF_INET, SOCK_STREAM, 0);
  if (fd < 0) return [NSString stringWithFormat:@"blocked (socket: %s)", strerror(errno)];
  struct timeval tv = {5, 0};
  setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
  struct sockaddr_in sa = {.sin_family = AF_INET, .sin_port = htons(443)};
  inet_pton(AF_INET, "1.1.1.1", &sa.sin_addr);
  int rc = connect(fd, (struct sockaddr *)&sa, sizeof sa);
  int err = errno;
  close(fd);
  return rc == 0 ? @"CONNECTED" : [NSString stringWithFormat:@"blocked (connect: %s)", strerror(err)];
}

static NSString *page(NSString *label) {
  return [NSString stringWithFormat:
      @"<!doctype html><title>wkprobe</title><p>%@</p><script>"
       "const post = m => window.webkit.messageHandlers.probe.postMessage(m);"
       "post('loaded');"
       "fetch('https://example.com/', {mode: 'no-cors'})"
       ".then(() => post('fetch SUCCEEDED'), e => post('fetch blocked: ' + e));"
       "</script>", label];
}

@interface Probe : NSObject <WKNavigationDelegate, WKURLSchemeHandler, WKScriptMessageHandler>
@end

@implementation Probe {
  NSWindow *_window;
  WKWebView *_web;
  NSArray<NSString *> *_steps;
  NSUInteger _step;
  NSMutableDictionary<NSString *, NSString *> *_loaded, *_fetch;
  int _schemeRequests, _contentCrashes;
}

- (void)start {
  _steps = @[ @"html", @"scheme" ];
  _loaded = [NSMutableDictionary new];
  _fetch = [NSMutableDictionary new];
  say(@"sandboxed: %@", sandbox_check(getpid(), NULL, 0) ? @"yes" : @"no");
  say(@"app tcp 1.1.1.1:443: %@", tcpProbe());

  WKWebViewConfiguration *cfg = [WKWebViewConfiguration new];
  [cfg setURLSchemeHandler:self forURLScheme:@"probe"];
  [cfg.userContentController addScriptMessageHandler:self name:@"probe"];
  _window = [[NSWindow alloc] initWithContentRect:NSMakeRect(0, 0, 480, 320)
                                        styleMask:NSWindowStyleMaskTitled
                                          backing:NSBackingStoreBuffered
                                            defer:NO];
  _web = [[WKWebView alloc] initWithFrame:_window.contentView.bounds configuration:cfg];
  _web.navigationDelegate = self;
  _window.contentView = _web;
  [_window makeKeyAndOrderFront:nil];
  [self runStep];
}

- (void)runStep {
  if (_step >= _steps.count) {
    [self finish];
    return;
  }
  NSString *name = _steps[_step];
  say(@"step %@: loading", name);
  if ([name isEqualToString:@"html"]) {
    [_web loadHTMLString:page(@"inline html") baseURL:nil];
  } else {
    [_web loadRequest:[NSURLRequest requestWithURL:[NSURL URLWithString:@"probe://app/index.html"]]];
  }
  NSUInteger step = _step;
  dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(kStepTimeout * NSEC_PER_SEC)),
                 dispatch_get_main_queue(), ^{
                   if (self->_step == step) {
                     say(@"step %@: timed out after %.0fs", name, kStepTimeout);
                     [self next];
                   }
                 });
}

- (void)next {
  _step++;
  [self runStep];
}

- (void)finish {
  say(@"RESULT html=%@ scheme=%@ schemeRequests=%d contentProcessCrashes=%d fetchHtml=%@ fetchScheme=%@",
      _loaded[@"html"] ?: @"NOT-LOADED", _loaded[@"scheme"] ?: @"NOT-LOADED", _schemeRequests,
      _contentCrashes, _fetch[@"html"] ?: @"none", _fetch[@"scheme"] ?: @"none");
  exit(0);
}

- (void)userContentController:(WKUserContentController *)ucc didReceiveScriptMessage:(WKScriptMessage *)msg {
  if (_step >= _steps.count) return;
  NSString *name = _steps[_step], *body = [msg.body description];
  say(@"step %@: js says %@", name, body);
  if ([body isEqualToString:@"loaded"]) {
    _loaded[name] = @"loaded";
  } else {
    _fetch[name] = body;
    [self next];
  }
}

- (void)webView:(WKWebView *)web startURLSchemeTask:(id<WKURLSchemeTask>)task {
  _schemeRequests++;
  say(@"scheme request: %@", task.request.URL);
  NSData *data = [page(@"custom scheme") dataUsingEncoding:NSUTF8StringEncoding];
  [task didReceiveResponse:[[NSURLResponse alloc] initWithURL:task.request.URL
                                                     MIMEType:@"text/html"
                                        expectedContentLength:(NSInteger)data.length
                                             textEncodingName:@"utf-8"]];
  [task didReceiveData:data];
  [task didFinish];
}

- (void)webView:(WKWebView *)web stopURLSchemeTask:(id<WKURLSchemeTask>)task {
}

- (void)webView:(WKWebView *)web didFinishNavigation:(WKNavigation *)nav {
  say(@"navigation finished");
}

- (void)webView:(WKWebView *)web didFailProvisionalNavigation:(WKNavigation *)nav withError:(NSError *)err {
  say(@"navigation failed (provisional): %@", err.localizedDescription);
}

- (void)webView:(WKWebView *)web didFailNavigation:(WKNavigation *)nav withError:(NSError *)err {
  say(@"navigation failed: %@", err.localizedDescription);
}

- (void)webViewWebContentProcessDidTerminate:(WKWebView *)web {
  _contentCrashes++;
  say(@"WebContent process terminated (%d so far)", _contentCrashes);
}
@end

int main(void) {
  @autoreleasepool {
    NSApplication *app = [NSApplication sharedApplication];
    [app setActivationPolicy:NSApplicationActivationPolicyRegular];
    Probe *probe = [Probe new];
    dispatch_async(dispatch_get_main_queue(), ^{
      [probe start];
    });
    [app run];
  }
  return 0;
}
