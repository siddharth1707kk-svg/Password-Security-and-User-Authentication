#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <ctype.h>
#include <time.h>

#define FILE_NAME "users.dat"
#define MAX_USERS 100
#define MAX_ATTEMPTS 3

// UNION
union UserInfo
{
    int adminLevel;
    char department[30];
};

// STRUCTURE
struct User
{
    char username[30];
    uint32_t passwordHash;
    uint32_t salt;
    int attempts;
    int locked;
    int role;
    union UserInfo info;
};

// GLOBAL VARIABLES
struct User *users = NULL;
int userCount = 0;

// STATIC STORAGE CLASS
static int totalLogins = 0;
static int successfulLogins = 0;
static int failedLogins = 0;

// FUNCTION DECLARATIONS
void loadUsers(void);
void saveUsers(void);
void registerUser(void);
void loginUser(void);
void changePassword(void);
void deleteUser(void);
void displayUsers(void);
void adminPanel(void);
void displayStatistics(void);
int checkPassword(char password[]);
uint32_t hashPassword(char password[], uint32_t salt);
int findUser(char username[]);
void addDefaultAdmin(void);
int countActiveUsers(int index);

// PASSWORD STRENGTH CHECKER
int checkPassword(char password[])
{
    int upper = 0, lower = 0;
    int digit = 0, special = 0;

    if (strlen(password) < 8)
        return 0;

    for (int i = 0; password[i] != '\0'; i++)
    {
        if (isupper((unsigned char)password[i]))
            upper = 1;

        else if (islower((unsigned char)password[i]))
            lower = 1;

        else if (isdigit((unsigned char)password[i]))
            digit = 1;

        else
            special = 1;
    }

    return upper && lower && digit && special;
}

// EDUCATIONAL HASH FUNCTION
// NOT SUITABLE FOR REAL PASSWORD SECURITY
uint32_t hashPassword(char password[], uint32_t salt)
{
    uint32_t hash = 2166136261u ^ salt;

    for (int i = 0; password[i] != '\0'; i++)
    {
        hash ^= (unsigned char)password[i];
        hash *= 16777619u;
    }

    return hash;
}

// FIND USER
int findUser(char username[])
{
    for (int i = 0; i < userCount; i++)
    {
        if (strcmp(users[i].username, username) == 0)
            return i;
    }

    return -1;
}

// SAVE DATA IN BINARY FILE
void saveUsers(void)
{
    FILE *fp = fopen(FILE_NAME, "wb");

    if (fp == NULL)
    {
        printf("File saving error!\n");
        return;
    }

    fwrite(&userCount, sizeof(int), 1, fp);

    fwrite(users, sizeof(struct User),
           userCount, fp);

    fclose(fp);
}

// LOAD DATA FROM BINARY FILE
void loadUsers(void)
{
    FILE *fp = fopen(FILE_NAME, "rb");

    if (fp == NULL)
        return;

    int count;

    if (fread(&count, sizeof(int), 1, fp) != 1 ||
        count < 0 || count > MAX_USERS)
    {
        fclose(fp);
        return;
    }

    if (count > 0)
    {
        users = malloc(count * sizeof(struct User));

        if (users == NULL)
        {
            fclose(fp);
            return;
        }

        userCount = count;

        if (fread(users, sizeof(struct User),
                  userCount, fp) != (size_t)userCount)
        {
            free(users);
            users = NULL;
            userCount = 0;
        }
    }

    fclose(fp);
}

// DEFAULT ADMIN ACCOUNT
void addDefaultAdmin(void)
{
    if (findUser("admin") != -1)
        return;

    if (userCount >= MAX_USERS)
        return;

    struct User *temp = realloc(
        users, (userCount + 1) * sizeof(struct User));

    if (temp == NULL)
        return;

    users = temp;

    struct User *u = &users[userCount];

    strcpy(u->username, "admin");

    u->salt = (uint32_t)time(NULL);
    u->passwordHash = hashPassword("Admin123!", u->salt);

    u->attempts = 0;
    u->locked = 0;
    u->role = 1;
    u->info.adminLevel = 1;

    userCount++;

    saveUsers();
}

// USER REGISTRATION
void registerUser(void)
{
    char username[30];
    char password[30];

    printf("\n===== USER REGISTRATION =====\n");

    if (userCount >= MAX_USERS)
    {
        printf("Maximum user limit reached!\n");
        return;
    }

    printf("Enter username: ");
    scanf("%29s", username);

    if (findUser(username) != -1)
    {
        printf("Username already exists!\n");
        return;
    }

    printf("Create password: ");
    scanf("%29s", password);

    if (!checkPassword(password))
    {
        printf("\nWeak Password!\n");
        printf("Use at least 8 characters with uppercase,");
        printf(" lowercase, digit and special character.\n");
        return;
    }

    struct User *temp = realloc(
        users, (userCount + 1) * sizeof(struct User));

    if (temp == NULL)
    {
        printf("Memory allocation failed!\n");
        return;
    }

    users = temp;

    struct User *u = &users[userCount];

    strcpy(u->username, username);

    u->salt = (uint32_t)time(NULL) + userCount;
    u->passwordHash = hashPassword(password, u->salt);

    u->attempts = 0;
    u->locked = 0;
    u->role = 0;

    strcpy(u->info.department, "General");

    userCount++;

    saveUsers();

    printf("\nRegistration Successful!\n");
}

// USER LOGIN
void loginUser(void)
{
    char username[30];
    char password[30];

    printf("\n===== USER LOGIN =====\n");

    printf("Enter username: ");
    scanf("%29s", username);

    int index = findUser(username);

    if (index == -1)
    {
        printf("User not found!\n");
        failedLogins++;
        return;
    }

    struct User *u = &users[index];

    if (u->locked)
    {
        printf("Account is locked!\n");
        return;
    }

    printf("Enter password: ");
    scanf("%29s", password);

    totalLogins++;

    if (hashPassword(password, u->salt) ==
        u->passwordHash)
    {
        u->attempts = 0;
        successfulLogins++;

        printf("\nLogin Successful!\n");
        printf("Welcome %s!\n", u->username);

        if (u->role == 1)
            printf("Administrator Account\n");
        else
            printf("Regular User Account\n");
    }
    else
    {
        u->attempts++;
        failedLogins++;

        printf("\nIncorrect Password!\n");

        if (u->attempts >= MAX_ATTEMPTS)
        {
            u->locked = 1;
            printf("Account Locked!\n");
        }
        else
        {
            printf("Attempts remaining: %d\n",
                   MAX_ATTEMPTS - u->attempts);
        }
    }

    saveUsers();
}

// CHANGE PASSWORD
void changePassword(void)
{
    char username[30];
    char oldPassword[30];
    char newPassword[30];

    printf("\n===== CHANGE PASSWORD =====\n");

    printf("Enter username: ");
    scanf("%29s", username);

    int index = findUser(username);

    if (index == -1)
    {
        printf("User not found!\n");
        return;
    }

    struct User *u = &users[index];

    if (u->locked)
    {
        printf("Account is locked!\n");
        return;
    }

    printf("Enter old password: ");
    scanf("%29s", oldPassword);

    if (hashPassword(oldPassword, u->salt) !=
        u->passwordHash)
    {
        printf("Incorrect old password!\n");
        return;
    }

    printf("Enter new password: ");
    scanf("%29s", newPassword);

    if (!checkPassword(newPassword))
    {
        printf("New password is too weak!\n");
        return;
    }

    u->salt = (uint32_t)time(NULL) + userCount;
    u->passwordHash = hashPassword(newPassword, u->salt);

    u->attempts = 0;

    saveUsers();

    printf("Password Changed Successfully!\n");
}

// DELETE USER
void deleteUser(void)
{
    char username[30];

    printf("\n===== DELETE ACCOUNT =====\n");

    printf("Enter username: ");
    scanf("%29s", username);

    int index = findUser(username);

    if (index == -1)
    {
        printf("User not found!\n");
        return;
    }

    if (users[index].role == 1)
    {
        printf("Cannot delete administrator!\n");
        return;
    }

    for (int i = index; i < userCount - 1; i++)
    {
        users[i] = users[i + 1];
    }

    userCount--;

    saveUsers();

    printf("Account Deleted Successfully!\n");
}

// DISPLAY USERS
void displayUsers(void)
{
    printf("\n===== REGISTERED USERS =====\n");

    if (userCount == 0)
    {
        printf("No users available!\n");
        return;
    }

    for (int i = 0; i < userCount; i++)
    {
        printf("\nUser %d\n", i + 1);

        printf("Username: %s\n", users[i].username);

        printf("Role: %s\n",
               users[i].role ? "Admin" : "User");

        printf("Status: %s\n",
               users[i].locked ? "Locked" : "Active");
    }
}

// RECURSIVE FUNCTION
int countActiveUsers(int index)
{
    if (index >= userCount)
        return 0;

    if (!users[index].locked)
        return 1 + countActiveUsers(index + 1);

    return countActiveUsers(index + 1);
}

// STATISTICS
void displayStatistics(void)
{
    printf("\n===== SYSTEM STATISTICS =====\n");

    printf("Total registered users: %d\n", userCount);

    printf("Active accounts: %d\n",
           countActiveUsers(0));

    printf("Total login attempts: %d\n", totalLogins);

    printf("Successful logins: %d\n",
           successfulLogins);

    printf("Failed logins: %d\n", failedLogins);
}

// ADMIN PANEL
void adminPanel(void)
{
    int choice;

    while (1)
    {
        printf("\n===== ADMIN PANEL =====\n");

        printf("1. Display All Users\n");
        printf("2. Delete User\n");
        printf("3. View Statistics\n");
        printf("4. Return to Main Menu\n");

        printf("Enter choice: ");
        scanf("%d", &choice);

        switch (choice)
        {
            case 1:
                displayUsers();
                break;

            case 2:
                deleteUser();
                break;

            case 3:
                displayStatistics();
                break;

            case 4:
                return;

            default:
                printf("Invalid choice!\n");
        }
    }
}

// MAIN FUNCTION
int main(int argc, char *argv[])
{
    int choice;

    printf("====================================\n");
    printf(" PASSWORD SECURITY AND USER SYSTEM\n");
    printf("====================================\n");

    if (argc > 1)
        printf("Data file: %s\n", argv[1]);

    loadUsers();

    addDefaultAdmin();

    while (1)
    {
        printf("\n========== MAIN MENU ==========\n");

        printf("1. User Registration\n");
        printf("2. User Login\n");
        printf("3. Change Password\n");
        printf("4. Delete Account\n");
        printf("5. Admin Panel\n");
        printf("6. View Statistics\n");
        printf("7. Exit\n");

        printf("\nEnter your choice: ");

        if (scanf("%d", &choice) != 1)
        {
            printf("Invalid input!\n");
            break;
        }

        switch (choice)
        {
            case 1:
                registerUser();
                break;

            case 2:
                loginUser();
                break;

            case 3:
                changePassword();
                break;

            case 4:
                deleteUser();
                break;

            case 5:
                adminPanel();
                break;

            case 6:
                displayStatistics();
                break;

            case 7:
                saveUsers();

                free(users);
                users = NULL;

                printf("\nThank you for using the system!\n");

                return 0;

            default:
                printf("Invalid choice! Try again.\n");
        }
    }

    free(users);
    return 0;
}
