import { Router } from 'express';
import { container } from 'tsyringe';
import { UsersController } from './users.controller';
import { authenticate } from '../../middlewares/authenticate';
import { validate } from '../../middlewares/validate';
import { updateProfileSchema, userLookupQuerySchema } from './users.dto';

const router = Router();
const usersController = container.resolve(UsersController);

router.get('/me', authenticate as any, usersController.getProfile.bind(usersController) as any);
router.patch('/me', authenticate as any, validate(updateProfileSchema), usersController.updateProfile.bind(usersController) as any);

// Core, not part of any feature: stock requests and rental contracts address
// people by email too, and must keep working while Peer Links is withdrawn.
router.get('/lookup', authenticate as any, validate(userLookupQuerySchema, 'query'), usersController.lookupUser.bind(usersController) as any);

export default router;
