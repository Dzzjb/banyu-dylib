//
//  TinyTest.m —— 最小化测试 dylib
//
//  目的：验证「注入 dylib 本身」是否导致闪退
//  行为：
//    - constructor 里只打一行 NSLog，不碰任何 UIKit/Foundation 对象
//    - 3 秒后（App 肯定已经起来了）在主线程弹一个 alert + 写文件
//
//  如果这个 dylib 装上后 App 还是闪退 → 问题在注入/签名/环境
//  如果能开且 3 秒后弹窗 → 注入链路正常，问题在我之前的 TokenHook 代码
//

#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>

static void TinyLog(NSString *s) {
    NSLog(@"[TinyTest] %@", s);
    @try {
        NSArray *dirs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES);
        if (dirs.count) {
            NSString *p = [dirs[0] stringByAppendingPathComponent:@"tinytest.log"];
            NSString *line = [s stringByAppendingString:@"\n"];
            NSFileHandle *fh = [NSFileHandle fileHandleForWritingAtPath:p];
            if (!fh) {
                [line writeToFile:p atomically:YES encoding:NSUTF8StringEncoding error:nil];
            } else {
                [fh seekToEndOfFile];
                [fh writeData:[line dataUsingEncoding:NSUTF8StringEncoding]];
                [fh closeFile];
            }
        }
    } @catch (NSException *e) { }
}

__attribute__((constructor))
static void TinyTestInit(void) {
    // 这里刻意不做任何重活
    NSLog(@"[TinyTest] constructor fired");
}

__attribute__((constructor))
static void TinyTestScheduler(void) {
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(3.0 * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{
        @try {
            TinyLog([NSString stringWithFormat:@"dylib 注入成功 - 时间=%@", [NSDate date]]);
            UIWindow *win = nil;
            for (UIWindow *w in UIApplication.sharedApplication.windows) {
                if (w.isKeyWindow) { win = w; break; }
            }
            if (!win) win = UIApplication.sharedApplication.windows.firstObject;
            UIViewController *vc = win.rootViewController;
            while (vc.presentedViewController) vc = vc.presentedViewController;
            if (!vc) { TinyLog(@"no rootVC"); return; }
            UIAlertController *ac = [UIAlertController
                alertControllerWithTitle:@"TinyTest"
                                 message:@"dylib 注入成功，注入链路没问题"
                          preferredStyle:UIAlertControllerStyleAlert];
            [ac addAction:[UIAlertAction actionWithTitle:@"好"
                                                 style:UIAlertActionStyleDefault
                                               handler:nil]];
            [vc presentViewController:ac animated:YES completion:nil];
        } @catch (NSException *e) {
            TinyLog([NSString stringWithFormat:@"exception: %@", e]);
        }
    });
}
