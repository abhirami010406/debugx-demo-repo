def get_user(user):
    if 'email' in user:
        return user['email']
    else:
        return None