//
//  cyanide_main.m (originally main.m)
//  Cyanide
//
//  Converted for xtool/SPM build: no main() function.
//  xtool generates its own entry point; language install and launch trace
//  run via constructor, and AppDelegate handles the device-support check
//  in configurationForConnectingSceneSession.

#import <UIKit/UIKit.h>
#import "AppDelegate.h"
#import "CyanideLanguage.h"
#import "SettingsViewController.h"

int main(int argc, char *argv[]) {
    @autoreleasepool {
        CyanideLanguageInstall();
        cyanide_launch_trace("main: launching");
        return UIApplicationMain(argc, argv, nil,
                                 NSStringFromClass([AppDelegate class]));
    }
}

#pragma mark - Unsupported device / iOS version

@interface CYUnsupportedViewController : UIViewController
@end

@implementation CYUnsupportedViewController

- (void)viewDidLoad
{
    [super viewDidLoad];
    self.view.backgroundColor = UIColor.systemBackgroundColor;

    UIImageView *icon = [[UIImageView alloc] initWithImage:
        [UIImage systemImageNamed:@"exclamationmark.triangle.fill"
                withConfiguration:[UIImageSymbolConfiguration configurationWithPointSize:44]]];
    icon.tintColor = UIColor.systemOrangeColor;

    UILabel *title = [UILabel new];
    title.text = @"Not Supported";
    title.font = [UIFont preferredFontForTextStyle:UIFontTextStyleTitle2];
    title.adjustsFontForContentSizeCategory = YES;

    UILabel *message = [UILabel new];
    message.text = [settings_unsupported_message() stringByAppendingString:
                    @"\n\nCyanide can't run here. Please uninstall it."];
    message.font = [UIFont preferredFontForTextStyle:UIFontTextStyleBody];
    message.adjustsFontForContentSizeCategory = YES;
    message.textColor = UIColor.secondaryLabelColor;
    message.textAlignment = NSTextAlignmentCenter;
    message.numberOfLines = 0;

    UIStackView *stack = [[UIStackView alloc] initWithArrangedSubviews:@[ icon, title, message ]];
    stack.axis = UILayoutConstraintAxisVertical;
    stack.alignment = UIStackViewAlignmentCenter;
    stack.spacing = 12;
    stack.translatesAutoresizingMaskIntoConstraints = NO;
    [self.view addSubview:stack];
    UILayoutGuide *g = self.view.readableContentGuide;
    [NSLayoutConstraint activateConstraints:@[
        [stack.leadingAnchor constraintEqualToAnchor:g.leadingAnchor],
        [stack.trailingAnchor constraintEqualToAnchor:g.trailingAnchor],
        [stack.centerYAnchor constraintEqualToAnchor:self.view.centerYAnchor],
    ]];
}

@end

@interface CYUnsupportedSceneDelegate : UIResponder <UIWindowSceneDelegate>
@property (nonatomic, strong) UIWindow *window;
@end

@implementation CYUnsupportedSceneDelegate

- (void)scene:(UIScene *)scene willConnectToSession:(UISceneSession *)session options:(UISceneConnectionOptions *)options
{
    if (![scene isKindOfClass:UIWindowScene.class]) return;
    self.window = [[UIWindow alloc] initWithWindowScene:(UIWindowScene *)scene];
    self.window.rootViewController = [CYUnsupportedViewController new];
    [self.window makeKeyAndVisible];
}

@end
