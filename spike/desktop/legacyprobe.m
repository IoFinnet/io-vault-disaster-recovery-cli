// BONY-3613 spike: the legacy WebKit WebView (WebKitLegacy, deprecated since macOS 10.14). Unlike
// WKWebView it renders in the app's own process, so the App Sandbox covers it. Loads an inline HTML
// string, then a page served in-process by an NSURLProtocol, and prints LEGACY lines.
// Build: clang -fobjc-arc -framework Cocoa -framework WebKit.
#import <Cocoa/Cocoa.h>
#import <WebKit/WebKit.h>
#include <arpa/inet.h>
#include <errno.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#pragma clang diagnostic ignored "-Wdeprecated-declarations"

extern int sandbox_check(pid_t pid, const char *operation, int type);

static const NSTimeInterval kStepTimeout = 25;
static int gSchemeRequests;

static void say(NSString *fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  NSString *s = [[NSString alloc] initWithFormat:fmt arguments:ap];
  va_end(ap);
  printf("LEGACY %s\n", s.UTF8String);
  fflush(stdout);
}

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

// The page reports through globals that the probe polls; WebKitLegacy has no message handlers.
static NSString *page(NSString *label) {
  return [NSString stringWithFormat:
      @"<!doctype html><title>legacy</title><p>%@</p><script>"
       "window.__probe = 'loaded';"
       "fetch('https://example.com/', {mode: 'no-cors'})"
       ".then(() => window.__fetch = 'fetch SUCCEEDED', e => window.__fetch = 'fetch blocked: ' + e);"
       "</script>", label];
}

// Serves probe:// from inside the app, the in-process equivalent of a WKURLSchemeHandler.
@interface ProbeProtocol : NSURLProtocol
@end

@implementation ProbeProtocol
+ (BOOL)canInitWithRequest:(NSURLRequest *)req {
  return [req.URL.scheme isEqualToString:@"probe"];
}
+ (NSURLRequest *)canonicalRequestForRequest:(NSURLRequest *)req {
  return req;
}
- (void)startLoading {
  gSchemeRequests++;
  say(@"scheme request: %@", self.request.URL);
  NSData *data = [page(@"custom scheme") dataUsingEncoding:NSUTF8StringEncoding];
  NSURLResponse *res = [[NSURLResponse alloc] initWithURL:self.request.URL
                                                 MIMEType:@"text/html"
                                    expectedContentLength:(NSInteger)data.length
                                         textEncodingName:@"utf-8"];
  [self.client URLProtocol:self didReceiveResponse:res cacheStoragePolicy:NSURLCacheStorageNotAllowed];
  [self.client URLProtocol:self didLoadData:data];
  [self.client URLProtocolDidFinishLoading:self];
}
- (void)stopLoading {
}
@end

@interface Probe : NSObject <WebFrameLoadDelegate>
@end

@implementation Probe {
  NSWindow *_window;
  WebView *_web;
  NSArray<NSString *> *_steps;
  NSUInteger _step;
  NSDate *_stepStarted;
  NSMutableDictionary<NSString *, NSString *> *_loaded, *_fetch;
}

- (void)start {
  _steps = @[ @"html", @"scheme" ];
  _loaded = [NSMutableDictionary new];
  _fetch = [NSMutableDictionary new];
  say(@"sandboxed: %@", sandbox_check(getpid(), NULL, 0) ? @"yes" : @"no");
  say(@"app tcp 1.1.1.1:443: %@", tcpProbe());

  [NSURLProtocol registerClass:[ProbeProtocol class]];
  [WebView registerURLSchemeAsLocal:@"probe"];
  _window = [[NSWindow alloc] initWithContentRect:NSMakeRect(0, 0, 480, 320)
                                        styleMask:NSWindowStyleMaskTitled
                                          backing:NSBackingStoreBuffered
                                            defer:NO];
  _web = [[WebView alloc] initWithFrame:_window.contentView.bounds frameName:nil groupName:nil];
  _web.frameLoadDelegate = self;
  _window.contentView = _web;
  [_window makeKeyAndOrderFront:nil];
  [NSTimer scheduledTimerWithTimeInterval:0.5 target:self selector:@selector(poll) userInfo:nil repeats:YES];
  [self runStep];
}

- (void)runStep {
  if (_step >= _steps.count) {
    say(@"RESULT html=%@ scheme=%@ schemeRequests=%d fetchHtml=%@ fetchScheme=%@",
        _loaded[@"html"] ?: @"NOT-LOADED", _loaded[@"scheme"] ?: @"NOT-LOADED", gSchemeRequests,
        _fetch[@"html"] ?: @"none", _fetch[@"scheme"] ?: @"none");
    exit(0);
  }
  NSString *name = _steps[_step];
  say(@"step %@: loading", name);
  _stepStarted = [NSDate date];
  if ([name isEqualToString:@"html"]) {
    [_web.mainFrame loadHTMLString:page(@"inline html") baseURL:nil];
  } else {
    [_web.mainFrame loadRequest:[NSURLRequest requestWithURL:[NSURL URLWithString:@"probe://app/index.html"]]];
  }
}

- (void)poll {
  if (_step >= _steps.count) return;
  NSString *name = _steps[_step];
  if ([[_web stringByEvaluatingJavaScriptFromString:@"window.__probe || ''"] isEqualToString:@"loaded"]) {
    _loaded[name] = @"loaded";
  }
  NSString *fetch = [_web stringByEvaluatingJavaScriptFromString:@"window.__fetch || ''"];
  if (fetch.length > 0) {
    say(@"step %@: page loaded=%@, %@", name, _loaded[name] ?: @"no", fetch);
    _fetch[name] = fetch;
  } else if (-[_stepStarted timeIntervalSinceNow] > kStepTimeout) {
    say(@"step %@: timed out after %.0fs", name, kStepTimeout);
  } else {
    return;
  }
  _step++;
  [self runStep];
}

- (void)webView:(WebView *)web didFinishLoadForFrame:(WebFrame *)frame {
  say(@"frame finished loading");
}

- (void)webView:(WebView *)web didFailProvisionalLoadWithError:(NSError *)err forFrame:(WebFrame *)frame {
  say(@"load failed (provisional): %@", err.localizedDescription);
}

- (void)webView:(WebView *)web didFailLoadWithError:(NSError *)err forFrame:(WebFrame *)frame {
  say(@"load failed: %@", err.localizedDescription);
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
